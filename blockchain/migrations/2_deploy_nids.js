const NIDSAttackLog = artifacts.require("NIDSAttackLog");

module.exports = function (deployer, network, accounts) {
  console.log(`\n🔗 Deploying NIDSAttackLog to ${network}`);
  console.log(`📋 Deployer: ${accounts[0]}`);
  
  deployer.deploy(NIDSAttackLog, { 
    from: accounts[0],
    gas: 3000000 
  }).then((instance) => {
    console.log(`✅ NIDSAttackLog deployed at: ${instance.address}`);
    console.log(`📦 Block: ${instance.transactionHash}`);
    
    // Save address to .env
    const fs = require('fs');
    const envPath = '../backend/.env';
    const envContent = fs.existsSync(envPath) 
      ? fs.readFileSync(envPath, 'utf8')
      : '';
    
    const updated = envContent.includes('CONTRACT_ADDRESS=')
      ? envContent.replace(/CONTRACT_ADDRESS=.*/, `CONTRACT_ADDRESS=${instance.address}`)
      : envContent + `\nCONTRACT_ADDRESS=${instance.address}`;
    
    fs.writeFileSync(envPath, updated);
    console.log(`💾 Contract address saved to backend/.env`);
  });
};
