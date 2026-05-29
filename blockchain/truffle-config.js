/**
 * Truffle Configuration for NIDS Blockchain
 * Supports: Ganache (local), Sepolia (testnet), Mainnet
 */
require('dotenv').config({ path: '../backend/.env' });
const HDWalletProvider = require('@truffle/hdwallet-provider');

module.exports = {
  contracts_directory: './contracts',
  contracts_build_directory: './build/contracts',
  migrations_directory: './migrations',

  networks: {
    // Ganache local blockchain
    development: {
      host: "127.0.0.1",
      port: 7545,           // Ganache GUI default
      network_id: "*",
      gas: 6721975,
      gasPrice: 20000000000
    },
    
    // Ganache CLI
    ganache: {
      host: "127.0.0.1",
      port: 8545,
      network_id: "1337",
      gas: 6721975
    },
    
    // Sepolia testnet (for testing)
    sepolia: {
      provider: () => new HDWalletProvider(
        process.env.PRIVATE_KEY,
        `https://sepolia.infura.io/v3/${process.env.INFURA_KEY}`
      ),
      network_id: 11155111,
      gas: 5500000,
      confirmations: 2,
      timeoutBlocks: 200,
      skipDryRun: true
    }
  },

  compilers: {
    solc: {
      version: "0.8.19",
      settings: {
        optimizer: {
          enabled: true,
          runs: 200
        }
      }
    }
  },

  plugins: ['truffle-plugin-verify'],
  
  api_keys: {
    etherscan: process.env.ETHERSCAN_API_KEY
  }
};
