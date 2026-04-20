import net from 'net';
import { v4 as uuidv4 } from 'uuid';
import firebaseLogger from './firebase.js';
import localAnalyzer from './gemini.js';
import telegramAlerter from './telegram.js';

class FTPHoneypot {
  constructor() {
    this.port = 2121; // Changed from 21 to avoid permission issues
    this.server = null;
    this.attemptCounts = new Map();
    this.sessions = new Map();
  }

  start() {
    this.server = net.createServer((socket) => {
      const clientIP = socket.remoteAddress;
      const sessionId = uuidv4();
      
      console.log(`🔗 FTP connection from ${clientIP} (Session: ${sessionId})`);
      
      this.sessions.set(sessionId, {
        socket: socket,
        ip: clientIP,
        authenticated: false,
        username: null,
        currentDir: '/'
      });

      // Send welcome message
      socket.write('220 Welcome to FTP Server\r\n');

      let dataBuffer = '';

      socket.on('data', (data) => {
        dataBuffer += data.toString();
        
        // Process complete commands (ending with \r\n)
        let lines = dataBuffer.split('\r\n');
        dataBuffer = lines.pop(); // Keep incomplete line in buffer
        
        for (let line of lines) {
          if (line.trim()) {
            this.handleFTPCommand(line.trim(), sessionId);
          }
        }
      });

      socket.on('error', (error) => {
        console.log(`❌ FTP socket error from ${clientIP}:`, error.message);
        this.sessions.delete(sessionId);
      });

      socket.on('close', () => {
        console.log(`🔚 FTP connection closed: ${clientIP}`);
        this.sessions.delete(sessionId);
      });
    });

    this.server.on('error', (error) => {
      if (error.code === 'EADDRINUSE') {
        console.error(`❌ FTP Honeypot: Port ${this.port} is already in use`);
        console.log('💡 Try running: npm run cleanup-ports');
        process.exit(1);
      } else {
        console.error(`❌ FTP Honeypot error:`, error.message);
      }
    });

    this.server.listen(this.port, '0.0.0.0', () => {
      console.log(`🎯 FTP Honeypot listening on port ${this.port}`);
    });
  }

  async handleFTPCommand(command, sessionId) {
    const session = this.sessions.get(sessionId);
    if (!session) return;

    const { socket, ip } = session;
    const parts = command.split(' ');
    const cmd = parts[0].toUpperCase();
    const args = parts.slice(1).join(' ');

    console.log(`📡 FTP command from ${ip}: ${command}`);

    // Log all commands
    await this.logCommand(ip, sessionId, command);

    switch (cmd) {
      case 'USER':
        session.username = args;
        socket.write(`331 Password required for ${args}\r\n`);
        break;

      case 'PASS':
        await this.handleLogin(ip, sessionId, session.username, args);
        if (session.username === 'testuser' && args === 'testpass') {
          session.authenticated = true;
          socket.write('230 Login successful\r\n');
          
          // Send alert for successful fake login
          await telegramAlerter.sendAlert(
            'post-login exploitation', 
            this.port, 
            ip, 
            `Successful FTP login: ${session.username}/${args}`, 
            0
          );
        } else {
          socket.write('530 Login incorrect\r\n');
        }
        break;

      case 'SYST':
        socket.write('215 UNIX Type: L8\r\n');
        break;

      case 'PWD':
        socket.write(`257 "${session.currentDir}" is current directory\r\n`);
        break;

      case 'CWD':
        session.currentDir = args || '/';
        socket.write(`250 Directory changed to ${session.currentDir}\r\n`);
        break;

      case 'LIST':
      case 'NLST':
        if (!session.authenticated) {
          socket.write('530 Please login with USER and PASS\r\n');
          break;
        }
        socket.write('150 Opening ASCII mode data connection for file list\r\n');
        setTimeout(() => {
          const fakeFileList = [
            'drwxr-xr-x 2 ftp ftp 4096 Dec 15 10:30 documents',
            'drwxr-xr-x 2 ftp ftp 4096 Dec 15 10:30 uploads',
            '-rw-r--r-- 1 ftp ftp 1234 Dec 15 10:30 config.txt',
            '-rw-r--r-- 1 ftp ftp 5678 Dec 15 10:30 database_backup.sql'
          ];
          socket.write('226 Transfer complete\r\n');
        }, 100);
        break;

      case 'RETR':
        if (!session.authenticated) {
          socket.write('530 Please login with USER and PASS\r\n');
          break;
        }
        socket.write(`150 Opening BINARY mode data connection for ${args}\r\n`);
        setTimeout(() => {
          socket.write('226 Transfer complete\r\n');
        }, 100);
        break;

      case 'STOR':
        if (!session.authenticated) {
          socket.write('530 Please login with USER and PASS\r\n');
          break;
        }
        socket.write(`150 Opening BINARY mode data connection for ${args}\r\n`);
        setTimeout(() => {
          socket.write('226 Transfer complete\r\n');
        }, 100);
        break;

      case 'TYPE':
        socket.write('200 Type set to I\r\n');
        break;

      case 'PASV':
        socket.write('227 Entering Passive Mode (127,0,0,1,15,160)\r\n');
        break;

      case 'QUIT':
        socket.write('221 Goodbye\r\n');
        socket.end();
        break;

      case 'NOOP':
        socket.write('200 OK\r\n');
        break;

      default:
        socket.write(`502 Command "${cmd}" not implemented\r\n`);
        break;
    }
  }

  async handleLogin(clientIP, sessionId, username, password) {
    const attemptKey = `${clientIP}:${this.port}`;
    const currentCount = (this.attemptCounts.get(attemptKey) || 0) + 1;
    this.attemptCounts.set(attemptKey, currentCount);

    const payload = `Username: ${username}, Password: ${password}`;
    const logData = {
      timestamp: new Date().toISOString(),
      ip: clientIP,
      port: this.port.toString(),
      payload: payload,
      attemptCount: currentCount,
      sessionId: sessionId,
      rawData: JSON.stringify({ username, password, type: 'login' }),
      attack_type: 'pending'
    };

    const docId = await firebaseLogger.saveLog(logData);
    if (docId) {
      const classification = await localAnalyzer.classifyThreat(payload);
      await firebaseLogger.updateAttackType(docId, classification);
      
      // Send alert if needed
      if (telegramAlerter.shouldAlert(classification, currentCount)) {
        await telegramAlerter.sendAlert(classification, this.port, clientIP, payload, currentCount);
      }
    }
  }

  async logCommand(clientIP, sessionId, command) {
    const logData = {
      timestamp: new Date().toISOString(),
      ip: clientIP,
      port: this.port.toString(),
      payload: `FTP Command: ${command}`,
      attemptCount: await firebaseLogger.getAttemptCount(clientIP, this.port.toString()),
      sessionId: sessionId,
      rawData: command,
      attack_type: 'pending'
    };

    const docId = await firebaseLogger.saveLog(logData);
    if (docId) {
      const classification = await localAnalyzer.classifyThreat(logData.payload);
      await firebaseLogger.updateAttackType(docId, classification);
      
      // Send alert for successful logins and important commands
      if (classification === 'post-login exploitation' || command.toLowerCase().includes('retr') || command.toLowerCase().includes('stor')) {
        await telegramAlerter.sendAlert(classification, this.port, clientIP, logData.payload, 0);
      }
    }
  }
}

export default FTPHoneypot;