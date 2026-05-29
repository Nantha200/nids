// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

/**
 * @title NIDSAttackLog
 * @dev PhD-Level Tamper-Proof Network Intrusion Detection System Log Storage
 * @notice Stores SHA-256 hashes of attack logs on Ethereum blockchain
 * Deployed on: Ganache (local) / Sepolia testnet / Hyperledger Fabric (enterprise)
 */
contract NIDSAttackLog {
    
    // ============ STRUCTS ============
    struct AttackRecord {
        bytes32 logHash;          // SHA-256 hash of the attack log JSON
        address reporter;         // NIDS node that reported the attack
        uint256 timestamp;        // Block timestamp
        uint256 blockNumber;      // Block number for auditability
        string attackType;        // Attack classification
        uint8 threatScore;        // 0-100 threat severity
        string sourceIP;          // Anonymized/hashed source IP
        bool verified;            // Consensus verification status
        uint256 verificationCount; // Number of nodes that verified
    }
    
    struct NodeInfo {
        address nodeAddress;
        string nodeId;
        bool isAuthorized;
        uint256 reportsCount;
        uint256 registeredAt;
    }
    
    // ============ STATE VARIABLES ============
    address public owner;
    uint256 public totalLogs;
    uint256 public totalAttacks;
    uint256 public constant VERIFICATION_THRESHOLD = 2;
    
    mapping(bytes32 => AttackRecord) public attackLogs;
    mapping(address => NodeInfo) public authorizedNodes;
    mapping(address => bool) public isAuthorized;
    mapping(bytes32 => address[]) public verifications;
    
    bytes32[] public logHashes;
    
    // ============ EVENTS ============
    event AttackLogged(
        bytes32 indexed logHash,
        address indexed reporter,
        string attackType,
        uint8 threatScore,
        uint256 timestamp
    );
    
    event LogVerified(
        bytes32 indexed logHash,
        address indexed verifier,
        uint256 verificationCount
    );
    
    event NodeAuthorized(address indexed node, string nodeId);
    event NodeRevoked(address indexed node);
    event ConsensusReached(bytes32 indexed logHash, uint256 verifications);
    
    // ============ MODIFIERS ============
    modifier onlyOwner() {
        require(msg.sender == owner, "NIDSLog: Only owner");
        _;
    }
    
    modifier onlyAuthorized() {
        require(isAuthorized[msg.sender], "NIDSLog: Unauthorized NIDS node");
        _;
    }
    
    modifier logExists(bytes32 _logHash) {
        require(attackLogs[_logHash].timestamp != 0, "NIDSLog: Log not found");
        _;
    }
    
    // ============ CONSTRUCTOR ============
    constructor() {
        owner = msg.sender;
        isAuthorized[msg.sender] = true;
        authorizedNodes[msg.sender] = NodeInfo({
            nodeAddress: msg.sender,
            nodeId: "MASTER_NODE",
            isAuthorized: true,
            reportsCount: 0,
            registeredAt: block.timestamp
        });
    }
    
    // ============ CORE FUNCTIONS ============
    
    /**
     * @dev Store attack log hash on-chain
     * @param _logHash SHA-256 hash of the attack log JSON
     * @param _attackType Type of attack (DDoS, PortScan, etc.)
     * @param _threatScore Threat severity 0-100
     * @param _sourceIP Hashed/anonymized source IP
     */
    function logAttack(
        bytes32 _logHash,
        string memory _attackType,
        uint8 _threatScore,
        string memory _sourceIP
    ) external onlyAuthorized returns (bool) {
        require(attackLogs[_logHash].timestamp == 0, "NIDSLog: Duplicate log hash");
        require(_threatScore <= 100, "NIDSLog: Invalid threat score");
        
        attackLogs[_logHash] = AttackRecord({
            logHash: _logHash,
            reporter: msg.sender,
            timestamp: block.timestamp,
            blockNumber: block.number,
            attackType: _attackType,
            threatScore: _threatScore,
            sourceIP: _sourceIP,
            verified: false,
            verificationCount: 0
        });
        
        logHashes.push(_logHash);
        totalLogs++;
        
        if (_threatScore >= 70) {
            totalAttacks++;
        }
        
        authorizedNodes[msg.sender].reportsCount++;
        
        emit AttackLogged(_logHash, msg.sender, _attackType, _threatScore, block.timestamp);
        return true;
    }
    
    /**
     * @dev Verify an existing log (consensus mechanism)
     */
    function verifyLog(bytes32 _logHash) 
        external 
        onlyAuthorized 
        logExists(_logHash) 
        returns (bool) 
    {
        address[] storage verifiers = verifications[_logHash];
        
        // Prevent double verification
        for (uint i = 0; i < verifiers.length; i++) {
            require(verifiers[i] != msg.sender, "NIDSLog: Already verified");
        }
        
        verifiers.push(msg.sender);
        attackLogs[_logHash].verificationCount = verifiers.length;
        
        emit LogVerified(_logHash, msg.sender, verifiers.length);
        
        // Mark as verified if threshold reached
        if (verifiers.length >= VERIFICATION_THRESHOLD) {
            attackLogs[_logHash].verified = true;
            emit ConsensusReached(_logHash, verifiers.length);
        }
        
        return true;
    }
    
    /**
     * @dev Batch log multiple attacks (gas efficient)
     */
    function batchLogAttacks(
        bytes32[] memory _logHashes,
        string[] memory _attackTypes,
        uint8[] memory _threatScores,
        string[] memory _sourceIPs
    ) external onlyAuthorized returns (uint256) {
        require(_logHashes.length == _attackTypes.length, "NIDSLog: Array length mismatch");
        require(_logHashes.length <= 50, "NIDSLog: Batch too large");
        
        uint256 stored = 0;
        for (uint i = 0; i < _logHashes.length; i++) {
            if (attackLogs[_logHashes[i]].timestamp == 0) {
                attackLogs[_logHashes[i]] = AttackRecord({
                    logHash: _logHashes[i],
                    reporter: msg.sender,
                    timestamp: block.timestamp,
                    blockNumber: block.number,
                    attackType: _attackTypes[i],
                    threatScore: _threatScores[i],
                    sourceIP: _sourceIPs[i],
                    verified: false,
                    verificationCount: 0
                });
                logHashes.push(_logHashes[i]);
                totalLogs++;
                stored++;
            }
        }
        return stored;
    }
    
    // ============ ADMIN FUNCTIONS ============
    
    function authorizeNode(address _node, string memory _nodeId) external onlyOwner {
        isAuthorized[_node] = true;
        authorizedNodes[_node] = NodeInfo({
            nodeAddress: _node,
            nodeId: _nodeId,
            isAuthorized: true,
            reportsCount: 0,
            registeredAt: block.timestamp
        });
        emit NodeAuthorized(_node, _nodeId);
    }
    
    function revokeNode(address _node) external onlyOwner {
        isAuthorized[_node] = false;
        authorizedNodes[_node].isAuthorized = false;
        emit NodeRevoked(_node);
    }
    
    // ============ VIEW FUNCTIONS ============
    
    function getLog(bytes32 _logHash) external view returns (AttackRecord memory) {
        return attackLogs[_logHash];
    }
    
    function getRecentLogs(uint256 count) external view returns (bytes32[] memory) {
        uint256 total = logHashes.length;
        uint256 returnCount = count > total ? total : count;
        bytes32[] memory recent = new bytes32[](returnCount);
        for (uint i = 0; i < returnCount; i++) {
            recent[i] = logHashes[total - 1 - i];
        }
        return recent;
    }
    
    function getTotalStats() external view returns (
        uint256 _totalLogs, 
        uint256 _totalAttacks,
        uint256 _authorizedNodes
    ) {
        return (totalLogs, totalAttacks, 0);
    }
    
    function isLogVerified(bytes32 _logHash) external view returns (bool) {
        return attackLogs[_logHash].verified;
    }
}
