package JellyFish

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
	dag           map[uint64]map[string]*BHeader // (round,state,sender)map from round to sender to block
	pendingBlocks map[uint64]map[string]*BHeader
	pendingReady  map[uint64]map[string]*BHeader
	chain         *Chain
	leader        map[uint64]string // map from round to leader
	readyblocks   map[uint64]map[string]*Ready
	readyRound    map[uint64]int               //每一轮受到的ready的数量yep
	done          map[uint64]map[string]*Done  // map from round to sender to Done
	elect         map[uint64]map[string][]byte // map from round to sender to sig
	round         uint64                       // current round
	moveRound     map[uint64]int
	logger        hclog.Logger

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
	n.dag = make(map[uint64]map[string]*BHeader)
	n.pendingBlocks = make(map[uint64]map[string]*BHeader)
	n.pendingReady = make(map[uint64]map[string]*BHeader)
	n.chain = &Chain{
		round:  0,
		blocks: make(map[string]*Block),
	}
	block := BHeader{&Block{
		Sender:            "zhang",
		Round:             0,
		PreviousHash:      nil,
		PreviousreadyHash: nil,
		Txs:               nil,
		TimeStamp:         0,
	}, "broadcast"}

	hash, _ := block.getHashAsString()
	n.chain.blocks[hash] = block.Block //拆除Bheader，为区块链赋值
	n.leader = make(map[uint64]string)
	n.done = make(map[uint64]map[string]*Done)
	n.readyblocks = make(map[uint64]map[string]*Ready) //修改添加一个ready集合证书
	n.elect = make(map[uint64]map[string][]byte)
	n.round = 1
	n.moveRound = make(map[uint64]int)
	n.readyRound = make(map[uint64]int)
	n.logger = hclog.New(&hclog.LoggerOptions{
		Name:   "QCDAG-node",
		Output: hclog.DefaultOutput,
		Level:  hclog.Level(conf.LogLevel),
	})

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
		//每轮都选个leader
		go n.broadcastBlock(currentRound)
		if currentRound%1 == 0 {
			go n.broadcastElect(currentRound)
		}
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

//选出ready状态的区块
func (n *Node) selectPreviousReadyBlocks(round uint64) map[string][]byte {
	n.lock.Lock()
	defer n.lock.Unlock()
	var previousreadyHash map[string][]byte
	previousreadyHash = make(map[string][]byte)
	if round == 0 {
		previousreadyHash = nil
		return previousreadyHash
	} //加入ready区块=================================

	for sender, block := range n.pendingReady[round] {
		hash, _ := block.getHash()
		previousreadyHash[sender] = hash
	}
	//for sender,block:=range n.dag[round]
	return previousreadyHash
}

// select at least 2f+1 blocks in last round----修改饮用规则
func (n *Node) selectPreviousBlocks(round uint64) map[string][]byte {
	n.lock.Lock()
	defer n.lock.Unlock()
	var previousHash map[string][]byte
	previousHash = make(map[string][]byte)
	if round == 0 {
		previousHash = nil
		return previousHash
	}
	//引用所有dag中的谋论的区块,只保留ready和finish的
	for sender, block := range n.dag[round] {
		if block.Status == "ready" || block.Status == "finish" {
			hash, _ := block.getHash()
			previousHash[sender] = hash
		}
	}
	return previousHash
}

//finish++,ready--
func (n *Node) storeDone(done *Done) {
	if _, ok := n.done[done.Round]; !ok {
		n.done[done.Round] = make(map[string]*Done)
	}
	if _, ok := n.done[done.Round][done.BlockSender]; !ok {
		n.done[done.Round][done.BlockSender] = done
		//因为done的肯定已经ready了，所以不用判断了
		n.readyRound[done.Round]--
		n.moveRound[done.Round]++
	}

}

//储存Ready状态的区块
func (n *Node) storeReady(ready *Ready) {
	if _, ok := n.readyblocks[ready.Round]; !ok {
		n.readyblocks[ready.Round] = make(map[string]*Ready)
	}
	if _, ok := n.readyblocks[ready.Round][ready.BlockSender]; !ok {
		n.readyblocks[ready.Round][ready.BlockSender] = ready
		n.readyRound[ready.Round]++
	}

}

func (n *Node) storeElectMsg(elect *Elect) {
	if _, ok := n.elect[elect.Round]; !ok {
		n.elect[elect.Round] = make(map[string][]byte)
	}
	n.elect[elect.Round][elect.Sender] = elect.PartialSig
}

func (n *Node) storePendingBlocks(block *BHeader) {
	if _, ok := n.pendingBlocks[block.Block.Round]; !ok {
		n.pendingBlocks[block.Block.Round] = make(map[string]*BHeader)
	}
	n.pendingBlocks[block.Block.Round][block.Block.Sender] = block
}

//更新dag
func (n *Node) tryToUpdateDAG(block *BHeader) {
	n.lock.Lock()
	defer n.lock.Unlock()
	//检查添加条件--已完成
	if n.checkWhetherCanAddToDAG(block) {
		if _, ok := n.dag[block.Block.Round]; !ok {
			n.dag[block.Block.Round] = make(map[string]*BHeader)
		}
		n.dag[block.Block.Round][block.Block.Sender] = block
		if block.Block.Round%1 == 0 { //这个地方要改掉，我们采用每一轮都有一个领导者的方式。就是将trytonextround和commit合并在一起，每一论都尝试以下。
			n.tryToCommitLeader(block.Block.Round)
			n.moveRound[block.Block.Round]++
			go n.tryToNextRound(block.Block.Round)

		} else {
			n.tryToCommitLeader(block.Block.Round)
		}
		go n.tryToUpdateDAGFromPending(block.Block.Round + 1) //此处将dag更新设置为每一轮都尝试从pending里更新
	} else {
		n.storePendingBlocks(block)
	}
}

//尝试从pending里加入DAG
func (n *Node) tryToUpdateDAGFromPending(round uint64) {
	n.lock.Lock()
	defer n.lock.Unlock()
	if _, ok := n.pendingBlocks[round]; !ok {
		return
	}
	for sender, block := range n.pendingBlocks[round] {
		delete(n.pendingBlocks[round], sender)
		go n.tryToUpdateDAG(block)
	}
}

//检测dag是否合法区块--若ready和finish状态可以更新。
func (n *Node) checkWhetherCanAddToDAG(block *BHeader) bool {
	// simply check whether the block's link-blocks all in DAG
	linkHash := block.Block.PreviousHash
	//如果已经是finish就不更新了。
	if (block.Status != "ready" && block.Status != "finish") ||
		(n.dag[block.Block.Round][block.Block.Sender].Status == "finish") {
		return false
	} else if block.Status == "ready" && block.Status == "finish" {

		for sender := range linkHash {
			if _, ok := n.dag[block.Block.Round-1][sender]; !ok {
				return false
			}
		}

	}
	return true
}

//选择领导者，不用改---SRBC的第一回合的作用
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
		//换一个地方调用尝试，当然这里也可以
		n.tryToCommitLeader(round - 1)
	}
}

//此处修改规则---已完成
func (n *Node) tryToNextRound(round uint64) {
	n.lock.Lock()
	defer n.lock.Unlock()
	if round != n.round {
		return
	}
	count := n.moveRound[round]
	countr := n.readyRound[round]
	if _, ok := n.done[round][n.name]; !ok {
		if countr+count >= n.quorumNum {
			n.round++
			go func() {
				n.nextRound <- round + 1
			}()
			go n.tryToNextRound(round + 1)
		}

	} else if count >= n.quorumNum {
		n.round++
		go func() {
			n.nextRound <- round + 1
		}()
		go n.tryToNextRound(round + 1)

	} else {
		return
	}
}

//提交领导者（按顺序交）
// commit a valid leader
func (n *Node) tryToCommitLeader(round uint64) {
	if round <= n.chain.round {
		return
	}
	if _, ok := n.leader[round]; ok {
		//已经finish
		if _, ok := n.done[round][n.leader[round]]; ok {
			//已经加入DAG--此处没有问题
			if _, ok := n.dag[round][n.leader[round]]; ok {
				n.tryToCommitAncestorLeader(round)
				block := n.dag[round][n.leader[round]]
				hash, _ := block.getHashAsString()
				n.chain.round = round
				n.chain.blocks[hash] = block.Block
				n.logger.Info("commit the leader block", "node", n.name, "round", round, "block-proposer", block.Block.Sender)
				commitTime := time.Now().UnixNano()
				latency := commitTime - block.Block.TimeStamp
				n.evaluation = append(n.evaluation, latency)
				n.commitAncestorBlocks(round)
				endTime := time.Now().UnixNano()
				n.commitTime = append(n.commitTime, endTime)
			}
		} else if n.dag[round][n.leader[round]].Status == "ready" {
			//ABA调用
		}
	}
}

// commit a valid leader's all uncommitted valid ancestor leader
func (n *Node) tryToCommitAncestorLeader(round uint64) {
	if round < 2 {
		return
	}
	if round-2 <= n.chain.round {
		return
	}
	validLeader := n.findValidLeader(round)
	for i := uint64(1); i < round; i = i + 2 {
		if _, ok := validLeader[i]; ok {
			block := n.dag[i][n.leader[i]]
			hash, _ := block.getHashAsString()
			n.chain.round = i
			n.chain.blocks[hash] = block.Block
			n.logger.Info("commit the ancestor leader block", "node", n.name, "round", i, "block-proposer", block.Block.Sender)
			commitTime := time.Now().UnixNano()
			latency := commitTime - block.Block.TimeStamp
			n.evaluation = append(n.evaluation, latency)
			n.commitAncestorBlocks(i)
		}
	}
}

// find all uncommitted valid ancestor leader
func (n *Node) findValidLeader(round uint64) map[uint64]string {
	templeBlocks := make(map[uint64]map[string]*BHeader)
	block := n.dag[round][n.leader[round]]

	hash, _ := block.getHashAsString()
	templeBlocks[round] = make(map[string]*BHeader)
	templeBlocks[round][hash] = block
	validLeader := make(map[uint64]string)

	r := round
	for {
		templeBlocks[r-1] = make(map[string]*BHeader)
		for _, b := range templeBlocks[r] {
			if b.Block.Round%2 == 1 && b.Block.Sender == n.leader[b.Block.Round] {
				validLeader[b.Block.Round] = b.Block.Sender
			}
			for sender := range b.Block.PreviousHash {
				linkBlock := n.dag[r-1][sender]
				hash, _ := linkBlock.getHashAsString()
				templeBlocks[r-1][hash] = linkBlock
			}
		}
		r--
		if r == 0 || r == n.chain.round {
			break
		}
	}
	return validLeader
}

// commit the leader's all uncommitted ancestor blocks
func (n *Node) commitAncestorBlocks(round uint64) {
	templeBlocks := make(map[uint64]map[string]*BHeader)
	block := n.dag[round][n.leader[round]]
	hash, _ := block.getHashAsString()
	templeBlocks[round] = make(map[string]*BHeader)
	templeBlocks[round][hash] = block
	r := round
	for {
		templeBlocks[r-1] = make(map[string]*BHeader)
		for hash, b := range templeBlocks[r] {
			if _, ok := n.chain.blocks[hash]; !ok {
				n.chain.blocks[hash] = b.Block
				commitTime := time.Now().UnixNano()
				latency := commitTime - b.Block.TimeStamp
				n.evaluation = append(n.evaluation, latency)
			}
			for sender := range b.Block.PreviousHash {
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

func (n *Node) NewBlock(round uint64, previousHash map[string][]byte, previousreadyHash map[string][]byte) BHeader {
	var batch [][]byte
	tx := generateTX(250)
	for i := 0; i < n.batchSize; i++ {
		batch = append(batch, tx)
	}
	timestamp := time.Now().UnixNano()
	return BHeader{Block: &Block{
		Sender:            n.name,
		Round:             round,
		PreviousHash:      previousHash,
		PreviousreadyHash: previousreadyHash,
		Txs:               batch,
		TimeStamp:         timestamp,
	},
		Status: "broadcast",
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

//func (n *Node) GiveBlockValue(round uint64)*Block{
//	if _, ok := n.dag[round]["finish"][n.leader[round]]; !ok {
//		if _,ok := n.dag[round]["ready"][n.leader[round]]; !ok {
//			return nil
//		}else{ return n.dag[round]["ready"][n.leader[round]] }
//	}else{
//		return n.dag[round]["finish"][n.leader[round]]
//	}
//
//}
func (n *Node) GiveBlockSender(round uint64, sender string) {}
