#!/usr/bin/env node

import portManager from './portManager.js';

async function cleanupPorts() {
  console.log('🧹 ShadowMesh Port Cleanup Utility');
  console.log('==================================\n');
  
  try {
    const portsInUse = await portManager.checkPortsInUse();
    
    if (portsInUse.length === 0) {
      console.log('✅ All ShadowMesh ports are already free!');
      process.exit(0);
    }
    
    console.log(`🔍 Found processes using ShadowMesh ports: ${portsInUse.join(', ')}`);
    console.log('🔄 Attempting to free these ports...\n');
    
    await portManager.killProcessesOnPorts(portsInUse);
    
    // Verify cleanup
    const stillInUse = await portManager.checkPortsInUse();
    
    if (stillInUse.length === 0) {
      console.log('\n✅ All ports have been successfully freed!');
      console.log('🚀 You can now start ShadowMesh with: npm start');
    } else {
      console.log(`\n⚠️  Some ports are still in use: ${stillInUse.join(', ')}`);
      console.log('💡 You may need to manually stop these processes or restart your system');
    }
    
  } catch (error) {
    console.error('❌ Error during port cleanup:', error.message);
    process.exit(1);
  }
}

cleanupPorts();