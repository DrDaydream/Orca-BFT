package jelly235

import (
	"Remora/config"
	"Remora/conn"
	"Remora/sign"
	"crypto/ed25519"
	"encoding/binary"
	"math"
	"reflect"
	"strconv"
	"sync"
	"time"

	"github.com/hashicorp/go-hclog"
	"go.dedis.ch/kyber/v3/share"
)

type Node struct {
	name          string
	lock          sync.RWMutex
	dag           map[uint64]map[string]*Block // map from round to sender to block
	pendingBlocks map[uint64]map[string]*Block
	chain         *Chain
	leader        map[uint64]string            // map from round to leader
	done          map[uint64]map[string]*Done  // map from round to sender to Done
	elect         map[uint64]map[string][]byte // map from round to sender to sig
	round         uint64
	comtLeader    map[uint64]bool
	movTag        bool // current round
	moveRound     map[uint64]int
	move2Round    map[uint64]int
	comtRDcount   map[uint64]int
	comtLDcount   map[uint64]int

	logger hclog.Logger

	nodeNum   int
	quorumNum int

	clusterAddr          map[string]string // map from name to address
	clusterPort          map[string]int    // map from name to p2pPort
	clusterAddrWithPorts map[string]uint8  // map from addr:port to index
	isFaulty             bool              // true indicate this node is faulty node

	maxPool     int
	trans       *conn.NetworkTransport
	batchSize   int
	roundNumber uint64 // the number of rounds the protocol will run

	//Used for ED25519 signature
	publicKeyMap map[string]ed25519.PublicKey
	privateKey   ed25519.PrivateKey

	//Used for threshold signature
	tsPublicKey  *share.PubPoly
	tsPrivateKey *share.PriShare

	reflectedTypesMap map[uint8]reflect.Type

	nextRound   chan uint64     // inform that the protocol can enter to next view
	leaderElect map[uint64]bool // mark whether have elect a leader in a round

	evaluation []int64 // store the latency of every blocks
	commitTime []int64 // the time that the leader is committed
	cbc        *CBC
}

func NewNode(conf *config.Config) *Node {
	var n Node
	n.name = conf.Name
	n.dag = make(map[uint64]map[string]*Block)
	n.pendingBlocks = make(map[uint64]map[string]*Block)
	n.comtLeader = make(map[uint64]bool)

	n.chain = &Chain{
		round:  0,
		blocks: make(map[string]*Block),
	}
	n.comtLDcount = make(map[uint64]int)
	n.comtRDcount = make(map[uint64]int)
	n.movTag = false
	block := &Block{
		Sender:       n.name,
		Round:        0,
		PreviousHash: nil,
		Txs:          nil,
		TimeStamp:    0,
		status:       "done",
		l2spath:      n.name,
	}
	hash, _ := block.getHashAsString()
	n.chain.blocks[hash] = block
	n.leader = make(map[uint64]string)
	n.done = make(map[uint64]map[string]*Done)
	n.elect = make(map[uint64]map[string][]byte)
	n.round = 1
	n.moveRound = make(map[uint64]int)
	n.move2Round = make(map[uint64]int)
	n.logger = hclog.New(&hclog.LoggerOptions{
		Name:   "Jelly23456-node",
		Output: hclog.DefaultOutput,
		Level:  hclog.Level(conf.LogLevel),
	})
	n.movTag = true
	n.clusterAddr = conf.ClusterAddr
	n.clusterPort = conf.ClusterPort
	n.clusterAddrWithPorts = conf.ClusterAddrWithPorts
	n.nodeNum = len(n.clusterAddr)
	n.quorumNum = int(math.Ceil(float64(2*n.nodeNum) / 3.0))
	n.isFaulty = conf.IsFaulty
	n.maxPool = conf.MaxPool
	n.batchSize = conf.BatchSize
	n.roundNumber = uint64(conf.Round)
	n.publicKeyMap = conf.PublicKeyMap
	n.privateKey = conf.PrivateKey
	n.tsPrivateKey = conf.TsPrivateKey
	n.tsPublicKey = conf.TsPublicKey

	n.reflectedTypesMap = reflectedTypesMap

	n.nextRound = make(chan uint64, 1)
	n.leaderElect = make(map[uint64]bool)
	return &n
}

// start the protocol and make it run target rounds
func (n *Node) RunLoop() {
	var currentRound uint64
	currentRound = 1
	start := time.Now().UnixNano()
	for {
		if currentRound > n.roundNumber {
			break
		}
		go n.broadcastBlock(currentRound) //每一轮都选一个领导块
		//if currentRound%2 == 0 {
		go n.broadcastElect(currentRound)
		//}
		select {
		case currentRound = <-n.nextRound:
		}
	}
	// wait all blocks are committed
	time.Sleep(5 * time.Second)

	n.lock.Lock()
	end := n.commitTime[len(n.commitTime)-1]
	pastTime := float64(end-start) / 1e9
	blockNum := len(n.evaluation)
	throughPut := float64(blockNum*n.batchSize) / pastTime
	totalTime := int64(0)
	for _, t := range n.evaluation {
		totalTime += t
	}
	latency := float64(totalTime) / 1e9 / float64(blockNum)
	n.lock.Unlock()

	n.logger.Info("the average", "latency", latency, "throughput", throughPut)
	n.logger.Info("the total commit", "block number", blockNum, "time", pastTime)
}

func (n *Node) InitCBC(conf *config.Config) {
	n.cbc = NewCBCer(n.name, conf.ClusterAddrWithPorts, n.trans, n.quorumNum, n.nodeNum, n.privateKey, n.tsPublicKey,
		n.tsPrivateKey)
}

// select at least 2f+1 blocks in last round
func (n *Node) selectPreviousBlocks(round uint64) map[string][]byte {
	n.lock.Lock()
	defer n.lock.Unlock()
	var previousHash map[string][]byte
	previousHash = make(map[string][]byte)
	if round == 0 {
		previousHash = nil
		return previousHash
	}
	for sender, block := range n.dag[round] {
		hash, _ := block.getHash()
		previousHash[sender] = hash
	}
	return previousHash
}

//存储done区块信息
func (n *Node) storeDone(done *Done) {
	if _, ok := n.done[done.Round]; !ok {
		n.done[done.Round] = make(map[string]*Done)
	}
	if _, ok := n.done[done.Round][done.BlockSender]; !ok {
		n.done[done.Round][done.BlockSender] = done
		if _, ok := n.dag[done.Round][done.BlockSender]; ok {
			n.dag[done.Round][done.BlockSender].status = "done"
		}
		n.tryToCommitLeader(done.Round)

		n.moveRound[done.Round]++

	}

}

func (n *Node) storeElectMsg(elect *Elect) {
	if _, ok := n.elect[elect.Round]; !ok {
		n.elect[elect.Round] = make(map[string][]byte)
	}
	n.elect[elect.Round][elect.Sender] = elect.PartialSig
}

func (n *Node) storePendingBlocks(block *Block) {
	if _, ok := n.pendingBlocks[block.Round]; !ok {
		n.pendingBlocks[block.Round] = make(map[string]*Block)
	}
	n.pendingBlocks[block.Round][block.Sender] = block
}

//修改--每一轮都尝试提交领导者块
//每一轮都
//此处的moveround其实是用于CBC-DELIVER的
func (n *Node) tryToUpdateDAG(block *Block) {
	n.lock.Lock()
	defer n.lock.Unlock()
	if n.checkWhetherCanAddToDAG(block) {
		if _, ok := n.dag[block.Round]; !ok {
			n.dag[block.Round] = make(map[string]*Block)
		}
		//n.logger.Info("ldcount", n.name, "is :::", block.l2spath)
		if block.l2spath != "" {
			//查看第block-round-1的领导者区块是否空
			n.comtLDcount[block.Round-1]++
			n.logger.Info("ldcount", n.name, "is :::", n.comtLDcount[block.Round-1])
			n.tryToCommitAncestorLeader(block.Round - 1)
		}
		if _, ok := block.PreviousHash[n.leader[block.Round-1]]; ok {
			n.comtRDcount[block.Round-1]++
			//n.tryToCommitLeader(block.Round - 1)
		}
		//轮推进，统一从此处调用--
		n.dag[block.Round][block.Sender] = block
		n.move2Round[block.Round]++
		//
		n.tryToCommitLeader(block.Round - 1)
		go n.tryToNextRound(block.Round)

		//}
		go n.tryToUpdateDAGFromPending(block.Round + 1)
	} else {

		n.storePendingBlocks(block)
	}
}

func (n *Node) tryToUpdateDAGFromPending(round uint64) {
	n.lock.Lock()
	defer n.lock.Unlock()
	if _, ok := n.pendingBlocks[round]; !ok {
		return
	}
	for sender, block := range n.pendingBlocks[round] {
		delete(n.pendingBlocks[round], sender)
		//n.logger.Info("try to update dag", block.status)
		go n.tryToUpdateDAG(block)
	}
}

func (n *Node) checkWhetherCanAddToDAG(block *Block) bool {
	// simply check whether the block's link-blocks all in DAG
	linkHash := block.PreviousHash
	for sender := range linkHash {
		if _, ok := n.dag[block.Round-1][sender]; !ok {
			return false
		}
	}
	return true
}

func (n *Node) tryToElectLeader(round uint64) {
	elect, _ := n.elect[round]
	if len(elect) >= n.quorumNum && !n.leaderElect[round] {
		n.leaderElect[round] = true
		var partialSig [][]byte
		data, err := encode(round)
		if err != nil {
			panic(err)
		}
		for _, sig := range elect {
			partialSig = append(partialSig, sig)
		}
		qc := sign.AssembleIntactTSPartial(partialSig, n.tsPublicKey, data, n.quorumNum, n.nodeNum)
		qcAsInt := binary.BigEndian.Uint32(qc)
		leaderId := int(qcAsInt) % n.nodeNum
		leaderName := "node" + strconv.Itoa(leaderId)
		// elect the leader in last round and try to commit
		n.leader[round-1] = leaderName
		n.tryToCommitLeader(round - 1)
	}
}

//此处修改规则--完成
func (n *Node) tryToNextRound(round uint64) {
	n.lock.Lock()
	defer n.lock.Unlock()
	if round != n.round {
		return
	}
	count := n.moveRound[round]
	countr := n.move2Round[round]
	if count >= n.quorumNum || (n.movTag && countr >= n.quorumNum) {
		n.round++
		n.movTag = false
		go func() {
			n.nextRound <- round + 1
		}()
		go n.tryToNextRound(round + 1)
	}
}

// commit a valid leader
func (n *Node) tryToCommitLeader(round uint64) {
	if round <= n.chain.round {
		return
	}
	if n.comtLeader[round] {
		return
	}
	if _, ok := n.leader[round]; ok {
		//2-deliver此处为
		//修改-----第一种情况--done判断哦
		//optimistic commit
		if _, ok := n.dag[round][n.leader[round]]; ok {
			if _, ok := n.done[round][n.leader[round]]; ok {
				if !n.comtLeader[round-1] {
					n.tryToCommitAncestorLeader(round)
				}
				block := n.dag[round][n.leader[round]]
				//n.logger.Info("commit the leader block", "node", n.name, "round", round, "block-proposer", block.Sender, "status", block.status)
				hash, _ := block.getHashAsString()
				n.comtLeader[round] = true
				n.chain.round = round
				n.chain.blocks[hash] = block //n.logger.Info("commit the leader block", "node", n.name, "round", round, "block-proposer", block.Sender, "status", block.status)
				commitTime := time.Now().UnixNano()
				latency := commitTime - block.TimeStamp
				n.evaluation = append(n.evaluation, latency)
				n.commitAncestorBlocks(round)
				endTime := time.Now().UnixNano()
				n.commitTime = append(n.commitTime, endTime)
			}
			//	deferred commit
		} else if n.comtRDcount[round] >= n.quorumNum {
			if !n.comtLeader[round-1] {
				n.tryToCommitAncestorLeader(round)
			}
			block := n.dag[round][n.leader[round]]
			hash, _ := block.getHashAsString()
			n.comtLeader[round] = true
			n.chain.round = round
			n.chain.blocks[hash] = block
			//n.logger.Info("commit the leader block", "node", n.name, "round", round, "block-proposer", block.Sender, "status", block.status, "22222222")
			commitTime := time.Now().UnixNano()
			latency := commitTime - block.TimeStamp
			n.evaluation = append(n.evaluation, latency)
			n.commitAncestorBlocks(round)
			endTime := time.Now().UnixNano()
			n.commitTime = append(n.commitTime, endTime)

		}
	}
}

//尝试提交上一个领导者块--修改
//deferred commit
// commit a valid leader's all uncommitted valid ancestor leader
func (n *Node) tryToCommitAncestorLeader(round uint64) {
	//要交上的是上一轮的--round-1的leader
	if round < 2 {
		return
	}
	//如果leader（r-1）已经被交过了就直接返回
	if n.comtLeader[round-1] {
		return
	}

	//延迟提交条件不满足，拖着把
	//这个地方加入ABA调用
	//如果aba返回1，就继续，如果返回0直接return
	if n.comtLDcount[round-1] < n.quorumNum {

		return
	}

	//走到这里这个情况肯定是还没交的
	validLeader := n.findValidLeader(round - 1)
	//for i := uint64(1); i < round; i = i + 2 {
	if validLeader != "" {
		block := n.dag[round-1][n.leader[round-1]]
		hash, _ := block.getHashAsString()
		n.chain.round = round - 1
		n.chain.blocks[hash] = block
		//已经教了，置为true
		n.comtLeader[round-1] = true
		n.logger.Info("commit the ancestor leader block", "node", n.name, "round", round-1, "block-proposer", block.Sender, "status", block.status)
		commitTime := time.Now().UnixNano()
		latency := commitTime - block.TimeStamp
		n.evaluation = append(n.evaluation, latency)
		//提交区块
		n.commitAncestorBlocks(round - 1)
	}
	//}
}

//查看上一个领导者是否合法---
// find all uncommitted valid ancestor leader
func (n *Node) findValidLeader(round uint64) string {
	validLeader := ""
	if b, ok := n.dag[round][n.leader[round]]; ok {
		if b.Sender == n.leader[b.Round] {
			validLeader = b.Sender
		}

	}

	return validLeader
}

// commit the leader's all uncommitted ancestor blocks
func (n *Node) commitAncestorBlocks(round uint64) {
	templeBlocks := make(map[uint64]map[string]*Block)
	block := n.dag[round][n.leader[round]]
	hash, _ := block.getHashAsString()
	templeBlocks[round] = make(map[string]*Block)
	templeBlocks[round][hash] = block
	r := round
	for {
		templeBlocks[r-1] = make(map[string]*Block)
		for hash, b := range templeBlocks[r] {
			if _, ok := n.chain.blocks[hash]; !ok {
				//提交非领导者块
				n.chain.blocks[hash] = b
				commitTime := time.Now().UnixNano()
				latency := commitTime - b.TimeStamp
				n.evaluation = append(n.evaluation, latency)
			}
			for sender := range b.PreviousHash {
				linkBlock := n.dag[r-1][sender]
				h, _ := linkBlock.getHashAsString()
				if _, ok := n.chain.blocks[h]; !ok {
					templeBlocks[r-1][h] = linkBlock
				}
			}
		}
		if len(templeBlocks[r-1]) == 0 {
			break
		}
		r--
	}
}

//区块更新--l2spath
func (n *Node) NewBlock(round uint64, previousHash map[string][]byte) *Block {
	var batch [][]byte

	tx := generateTX(250)
	for i := 0; i < n.batchSize; i++ {
		batch = append(batch, tx)
	}
	timestamp := time.Now().UnixNano()
	if _, ok := n.dag[round-2][n.leader[round-2]]; ok {

		return &Block{
			Sender:       n.name,
			Round:        round,
			PreviousHash: previousHash,
			Txs:          batch,
			TimeStamp:    timestamp,
			status:       "propose",
			l2spath:      n.name,
		}
	}
	return &Block{
		Sender:       n.name,
		Round:        round,
		PreviousHash: previousHash,
		Txs:          batch,
		TimeStamp:    timestamp,
		status:       "propose",
		l2spath:      "12345",
	}

}

func (n *Node) verifySigED25519(peer string, data interface{}, sig []byte) bool {
	pubKey, ok := n.publicKeyMap[peer]
	if !ok {
		n.logger.Error("node is unknown", "node", peer)
		return false
	}
	dataAsBytes, err := encode(data)
	if err != nil {
		n.logger.Error("fail to encode the data", "error", err)
		return false
	}
	ok, err = sign.VerifySignEd25519(pubKey, dataAsBytes, sig)
	if err != nil {
		n.logger.Error("fail to verify the ED25519 signature", "error", err)
		return false
	}
	return ok
}

func (n *Node) IsFaultyNode() bool {
	return n.isFaulty
}
