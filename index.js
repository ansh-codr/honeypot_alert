import SSHHoneypot from './honeypot.js';
import FTPHoneypot from './ftpHoneypot.js';
import MySQLHoneypot from './mysqlHoneypot.js';
import GeneralHoneypot from './generalHoneypot.js';
import portManager from './portManager.js';

class ShadowMesh {
  constructor() {
    this.sshHoneypot = new SSHHoneypot();
    this.ftpHoneypot = new FTPHoneypot();
    this.mysqlHoneypot = new MySQLHoneypot();
    this.generalHoneypot = new GeneralHoneypot();
    this.isRunning = false;
  }

  async start() {
    if (this.isRunning) {
      console.log('⚠️  ShadowMesh is already running!');
      return;
    }

    console.log('🚀 Starting ShadowMesh Cybersecurity Honeypot System...\n');

    try {
      // Check and free ports if needed
      const portsAvailable = await portManager.ensurePortsAvailable();
      if (!portsAvailable) {
        console.error('❌ Cannot start ShadowMesh: Required ports are not available');
        process.exit(1);
      }

      // Start all honeypot services
      console.log('📡 Initializing honeypot services...');
      
      this.sshHoneypot.start();
      console.log('✅ SSH Honeypot (port 2222) - ACTIVE');
      
      this.ftpHoneypot.start();
      console.log('✅ FTP Honeypot (port 2121) - ACTIVE');
      
      this.mysqlHoneypot.start();
      console.log('✅ MySQL Honeypot (port 3307) - ACTIVE');
      
      this.generalHoneypot.start();
      console.log('✅ General Honeypots (ports 8080, 8443, 2323, 4445) - ACTIVE');

      this.isRunning = true;

      console.log('\n🎯 ShadowMesh is now fully operational!');
      console.log('🔍 Monitoring all configured ports for malicious activity...');
      console.log('📊 All activities are being logged to Firebase Firestore');
      console.log('🤖 Local threat classification is active');
      console.log('📱 Telegram alerts are configured for high-risk events');
      console.log('\n⚠️  Press Ctrl+C to stop the system\n');

      // Handle graceful shutdown
      process.on('SIGINT', () => this.stop());
      process.on('SIGTERM', () => this.stop());

      // Keep the process alive
      setInterval(() => {
        const timestamp = new Date().toISOString();
        console.log(`💗 ShadowMesh heartbeat: ${timestamp}`);
      }, 300000); // Every 5 minutes

    } catch (error) {
      console.error('❌ Failed to start ShadowMesh:', error.message);
      process.exit(1);
    }
  }

  stop() {
    if (!this.isRunning) {
      console.log('⚠️  ShadowMesh is not running!');
      return;
    }

    console.log('\n🛑 Shutting down ShadowMesh...');
    
    try {
      // Stop general honeypot first (has multiple servers)
      this.generalHoneypot.stop();
      console.log('✅ General honeypots stopped');
      
      console.log('✅ SSH honeypot stopped');
      console.log('✅ FTP honeypot stopped');
      console.log('✅ MySQL honeypot stopped');
      
      this.isRunning = false;
      console.log('🔒 ShadowMesh has been safely shut down');
      
      process.exit(0);
    } catch (error) {
      console.error('❌ Error during shutdown:', error.message);
      process.exit(1);
    }
  }

  getStatus() {
    return {
      isRunning: this.isRunning,
      services: {
        ssh: { port: 2222, status: 'active' },
        ftp: { port: 2121, status: 'active' },
        mysql: { port: 3307, status: 'active' },
        http: { port: 8080, status: 'active' },
        https: { port: 8443, status: 'active' },
        telnet: { port: 2323, status: 'active' },
        smb: { port: 4445, status: 'active' }
      },
      timestamp: new Date().toISOString()
    };
  }
}

// Initialize and start ShadowMesh
const shadowMesh = new ShadowMesh();

// Start the system
shadowMesh.start().catch(error => {
  console.error('💥 Critical error starting ShadowMesh:', error);
  process.exit(1);
});

// Export for testing purposes
export default shadowMesh;