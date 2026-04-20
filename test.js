import net from 'net';
import ssh2 from 'ssh2';
const { Client: SSHClient } = ssh2;

class ShadowMeshTester {
  constructor() {
    this.testResults = [];
  }

  async runAllTests() {
    console.log('🧪 Starting ShadowMesh Test Suite...\n');

    // Wait for services to start
    await this.delay(2000);

    try {
      await this.testSSHHoneypot();
      await this.testFTPConnection();
      await this.testMySQLConnection();
      await this.testHTTPConnection();
      await this.testTelnetConnection();

      this.printResults();
    } catch (error) {
      console.error('❌ Test suite error:', error.message);
    }
  }

  async testSSHHoneypot() {
    console.log('🔐 Testing SSH Honeypot...');
    
    return new Promise((resolve) => {
      const conn = new SSHClient();
      
      conn.on('ready', () => {
        console.log('✅ SSH: Connection accepted (deceptive trap activated)');
        this.testResults.push({ service: 'SSH', test: 'Fake login', status: 'PASS' });
        
        conn.exec('ls', (err, stream) => {
          if (err) {
            console.log('❌ SSH: Command execution failed');
            this.testResults.push({ service: 'SSH', test: 'Command execution', status: 'FAIL' });
            conn.end();
            resolve();
            return;
          }
          
          stream.on('close', () => {
            console.log('✅ SSH: Command executed successfully');
            this.testResults.push({ service: 'SSH', test: 'Command execution', status: 'PASS' });
            conn.end();
            resolve();
          });
          
          stream.stderr.on('data', (data) => {
            console.log('SSH STDERR:', data.toString());
          });
        });
      });
      
      conn.on('error', (err) => {
        if (err.level === 'client-authentication') {
          console.log('✅ SSH: Authentication rejected (expected behavior)');
          this.testResults.push({ service: 'SSH', test: 'Auth rejection', status: 'PASS' });
        } else {
          console.log('❌ SSH: Unexpected error:', err.message);
          this.testResults.push({ service: 'SSH', test: 'Connection', status: 'FAIL' });
        }
        resolve();
      });
      
      // Test multiple login attempts to trigger deceptive trap
      for (let i = 0; i < 6; i++) {
        setTimeout(() => {
          conn.connect({
            host: 'localhost',
            port: 2222,
            username: 'testuser',
            password: 'wrongpass' + i
          });
        }, i * 100);
      }
    });
  }

  async testFTPConnection() {
    console.log('📁 Testing FTP Honeypot...');
    
    return new Promise((resolve) => {
      const client = net.createConnection(2121, 'localhost');
      
      client.on('connect', () => {
        console.log('✅ FTP: Connection established');
        this.testResults.push({ service: 'FTP', test: 'Connection', status: 'PASS' });
        
        // Send FTP commands
        setTimeout(() => client.write('USER testuser\r\n'), 100);
        setTimeout(() => client.write('PASS testpass\r\n'), 200);
        setTimeout(() => client.write('LIST\r\n'), 300);
        setTimeout(() => client.write('QUIT\r\n'), 400);
      });
      
      client.on('data', (data) => {
        const response = data.toString();
        console.log('📡 FTP Response:', response.trim());
        
        if (response.includes('230') || response.includes('OK')) {
          console.log('✅ FTP: Login successful');
          this.testResults.push({ service: 'FTP', test: 'Fake login', status: 'PASS' });
        }
      });
      
      client.on('error', (err) => {
        console.log('❌ FTP: Connection error:', err.message);
        this.testResults.push({ service: 'FTP', test: 'Connection', status: 'FAIL' });
      });
      
      client.on('close', () => {
        console.log('✅ FTP: Connection closed');
        resolve();
      });
      
      setTimeout(() => {
        client.destroy();
        resolve();
      }, 2000);
    });
  }

  async testMySQLConnection() {
    console.log('🗄️  Testing MySQL Honeypot...');
    
    return new Promise((resolve) => {
      const client = net.createConnection(3307, 'localhost');
      
      client.on('connect', () => {
        console.log('✅ MySQL: Connection established');
        this.testResults.push({ service: 'MySQL', test: 'Connection', status: 'PASS' });
      });
      
      client.on('data', (data) => {
        console.log('📡 MySQL: Received handshake packet');
        this.testResults.push({ service: 'MySQL', test: 'Handshake', status: 'PASS' });
        
        // Send fake login packet
        const loginPacket = Buffer.alloc(50);
        loginPacket.writeUIntLE(46, 0, 3); // Packet length
        loginPacket.writeUInt8(1, 3); // Packet number
        Buffer.from('testuser').copy(loginPacket, 36);
        client.write(loginPacket);
      });
      
      client.on('error', (err) => {
        console.log('❌ MySQL: Connection error:', err.message);
        this.testResults.push({ service: 'MySQL', test: 'Connection', status: 'FAIL' });
      });
      
      client.on('close', () => {
        console.log('✅ MySQL: Connection closed');
        resolve();
      });
      
      setTimeout(() => {
        client.destroy();
        resolve();
      }, 2000);
    });
  }

  async testHTTPConnection() {
    console.log('🌐 Testing HTTP Honeypot...');
    
    return new Promise((resolve) => {
      const client = net.createConnection(8080, 'localhost');
      
      client.on('connect', () => {
        console.log('✅ HTTP: Connection established');
        this.testResults.push({ service: 'HTTP', test: 'Connection', status: 'PASS' });
        
        // Send HTTP request
        const httpRequest = 'GET /admin HTTP/1.1\r\nHost: localhost\r\nUser-Agent: TestBot/1.0\r\n\r\n';
        client.write(httpRequest);
      });
      
      client.on('data', (data) => {
        const response = data.toString();
        console.log('📡 HTTP: Received response');
        
        if (response.includes('HTTP/1.1 200 OK')) {
          console.log('✅ HTTP: Fake admin page served');
          this.testResults.push({ service: 'HTTP', test: 'Admin page', status: 'PASS' });
        }
      });
      
      client.on('error', (err) => {
        console.log('❌ HTTP: Connection error:', err.message);
        this.testResults.push({ service: 'HTTP', test: 'Connection', status: 'FAIL' });
      });
      
      client.on('close', () => {
        console.log('✅ HTTP: Connection closed');
        resolve();
      });
      
      setTimeout(() => {
        client.destroy();
        resolve();
      }, 2000);
    });
  }

  async testTelnetConnection() {
    console.log('📞 Testing Telnet Honeypot...');
    
    return new Promise((resolve) => {
      const client = net.createConnection(2323, 'localhost');
      
      client.on('connect', () => {
        console.log('✅ Telnet: Connection established');
        this.testResults.push({ service: 'Telnet', test: 'Connection', status: 'PASS' });
        
        setTimeout(() => client.write('admin\r\n'), 100);
        setTimeout(() => client.write('password123\r\n'), 200);
      });
      
      client.on('data', (data) => {
        const response = data.toString();
        console.log('📡 Telnet Response:', response.trim());
        
        if (response.includes('login:') || response.includes('Password:')) {
          console.log('✅ Telnet: Fake login prompt working');
          this.testResults.push({ service: 'Telnet', test: 'Login prompt', status: 'PASS' });
        }
      });
      
      client.on('error', (err) => {
        console.log('❌ Telnet: Connection error:', err.message);
        this.testResults.push({ service: 'Telnet', test: 'Connection', status: 'FAIL' });
      });
      
      client.on('close', () => {
        console.log('✅ Telnet: Connection closed');
        resolve();
      });
      
      setTimeout(() => {
        client.destroy();
        resolve();
      }, 2000);
    });
  }

  printResults() {
    console.log('\n📊 TEST RESULTS SUMMARY');
    console.log('=' .repeat(50));
    
    let passed = 0;
    let failed = 0;
    
    this.testResults.forEach(result => {
      const status = result.status === 'PASS' ? '✅' : '❌';
      console.log(`${status} ${result.service}: ${result.test} - ${result.status}`);
      
      if (result.status === 'PASS') passed++;
      else failed++;
    });
    
    console.log('\n' + '='.repeat(50));
    console.log(`📈 Total Tests: ${passed + failed}`);
    console.log(`✅ Passed: ${passed}`);
    console.log(`❌ Failed: ${failed}`);
    console.log(`📊 Success Rate: ${((passed / (passed + failed)) * 100).toFixed(1)}%`);
    
    if (failed === 0) {
      console.log('\n🎉 All tests passed! ShadowMesh is working correctly.');
    } else {
      console.log('\n⚠️  Some tests failed. Check the logs above for details.');
    }
  }

  delay(ms) {
    return new Promise(resolve => setTimeout(resolve, ms));
  }
}

// Run tests if this file is executed directly
if (import.meta.url === `file://${process.argv[1]}`) {
  const tester = new ShadowMeshTester();
  tester.runAllTests();
}

export default ShadowMeshTester;