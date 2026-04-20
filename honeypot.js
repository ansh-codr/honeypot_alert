import ssh2 from 'ssh2';
const { Server } = ssh2;
import { v4 as uuidv4 } from 'uuid';
import firebaseLogger from './firebase.js';
import localAnalyzer from './gemini.js';
import telegramAlerter from './telegram.js';
import crypto from 'crypto';

class SSHHoneypot {
  constructor() {
    this.port = 2222;
    this.server = new Server({
      hostKeys: [this.generateHostKey()]
    });
    this.attemptCounts = new Map();
    this.activeSessions = new Map();
  }

  generateHostKey() {
    // Generate a proper RSA key pair for the SSH server
    const { privateKey } = crypto.generateKeyPairSync('rsa', {
      modulusLength: 2048,
      privateKeyEncoding: {
        type: 'pkcs1',
        format: 'pem'
      },
      publicKeyEncoding: {
        type: 'pkcs1',
        format: 'pem'
      }
    });
    
    return privateKey;
  }

  start() {
    this.server.on('connection', (client, info) => {
      const clientIP = info.ip;
      const sessionId = uuidv4();
      
      console.log(`🔗 SSH connection from ${clientIP} (Session: ${sessionId})`);
      
      client.on('authentication', (ctx) => {
        this.handleAuthentication(ctx, clientIP, sessionId);
      });

      client.on('ready', () => {
        console.log(`✅ SSH client ready: ${clientIP}`);
        this.handleSuccessfulLogin(client, clientIP, sessionId);
      });

      client.on('session', (accept) => {
        const session = accept();
        this.handleSession(session, clientIP, sessionId);
      });

      client.on('error', (err) => {
        console.log(`❌ SSH client error from ${clientIP}:`, err.message);
      });
    });

    this.server.on('error', (error) => {
      if (error.code === 'EADDRINUSE') {
        console.error(`❌ SSH Honeypot: Port ${this.port} is already in use`);
        console.log('💡 Try running: npm run cleanup-ports');
        process.exit(1);
      } else {
        console.error(`❌ SSH Honeypot error:`, error.message);
      }
    });

    this.server.listen(this.port, '0.0.0.0', () => {
      console.log(`🎯 SSH Honeypot listening on port ${this.port}`);
    });
  }

  async handleAuthentication(ctx, clientIP, sessionId) {
    const username = ctx.username;
    const password = ctx.method === 'password' ? ctx.password : 'N/A';
    
    const attemptKey = `${clientIP}:${this.port}`;
    const currentCount = (this.attemptCounts.get(attemptKey) || 0) + 1;
    this.attemptCounts.set(attemptKey, currentCount);

    const payload = `Username: ${username}, Password: ${password}, Method: ${ctx.method}`;
    const logData = {
      timestamp: new Date().toISOString(),
      ip: clientIP,
      port: this.port.toString(),
      payload: payload,
      attemptCount: currentCount,
      sessionId: sessionId,
      rawData: JSON.stringify({ username, password, method: ctx.method }),
      attack_type: 'pending'
    };

    // Save to Firebase
    const docId = await firebaseLogger.saveLog(logData);
    
    // Classify with AI
    if (docId) {
      const classification = await localAnalyzer.classifyThreat(payload);
      await firebaseLogger.updateAttackType(docId, classification);
      
      // Send alert if needed
      if (telegramAlerter.shouldAlert(classification, currentCount) || currentCount >= 5) {
        await telegramAlerter.sendAlert(classification, this.port, clientIP, payload, currentCount);
      }
    }

    // Deceptive trap: Allow login after 5 failed attempts
    if (currentCount >= 5) {
      console.log(`🪤 Activating deceptive trap for ${clientIP} (${currentCount} attempts)`);
      ctx.accept();
      return;
    }

    ctx.reject();
  }

  handleSuccessfulLogin(client, clientIP, sessionId) {
    this.activeSessions.set(sessionId, { client, ip: clientIP, startTime: new Date() });
    
    // Log successful login
    const payload = `Successful SSH login (deceptive trap activated)`;
    this.logActivity(clientIP, sessionId, payload);
    
    // Send high-priority alert
    telegramAlerter.sendAlert('post-login exploitation', this.port, clientIP, payload, 0);
  }

  handleSession(session, clientIP, sessionId) {
    session.once('exec', (accept, reject, info) => {
      const command = info.command;
      console.log(`💻 SSH command from ${clientIP}: ${command}`);
      
      const stream = accept();
      const response = this.generateFakeResponse(command);
      
      // Log command execution
      const payload = `Command: ${command}`;
      this.logActivity(clientIP, sessionId, payload);
      
      stream.write(response);
      stream.exit(0);
      stream.end();
    });

    session.once('shell', (accept) => {
      const stream = accept();
      
      stream.write('Welcome to Ubuntu 20.04.3 LTS (GNU/Linux 5.4.0-91-generic x86_64)\r\n');
      stream.write('root@honeypot:~# ');
      
      let commandBuffer = '';
      
      stream.on('data', (data) => {
        const input = data.toString();
        
        // Handle backspace and other control characters
        for (let char of input) {
          if (char === '\r' || char === '\n') {
            // Execute command
            if (commandBuffer.trim()) {
              console.log(`💻 SSH shell command from ${clientIP}: ${commandBuffer.trim()}`);
              
              // Log shell command
              const payload = `Shell Command: ${commandBuffer.trim()}`;
              this.logActivity(clientIP, sessionId, payload);
              
              const response = this.generateFakeResponse(commandBuffer.trim());
              stream.write('\r\n' + response + '\r\nroot@honeypot:~# ');
            } else {
              stream.write('\r\nroot@honeypot:~# ');
            }
            commandBuffer = '';
          } else if (char === '\x7f' || char === '\b') {
            // Handle backspace
            if (commandBuffer.length > 0) {
              commandBuffer = commandBuffer.slice(0, -1);
              stream.write('\b \b');
            }
          } else if (char >= ' ' && char <= '~') {
            // Printable character
            commandBuffer += char;
            stream.write(char);
          }
        }
      });
      
      stream.on('close', () => {
          console.log(`💻 SSH shell command from ${clientIP}: ${command}`);
          
          // Log shell command
          const payload = `Shell Command: ${command}`;
          this.logActivity(clientIP, sessionId, payload);
          
          const response = this.generateFakeResponse(command);
          stream.write('\r\n' + response + '\r\nroot@honeypot:~# ');
        console.log(`🔚 SSH shell session ended: ${clientIP}`);
      });
    });
  }

  generateFakeResponse(command) {
    const cmd = command.toLowerCase().trim();
    
    switch (cmd) {
      case 'ls':
      case 'ls -la':
        return 'total 24\ndrwxr-xr-x 2 root root 4096 Dec 15 10:30 .\ndrwxr-xr-x 3 root root 4096 Dec 15 10:29 ..\n-rw-r--r-- 1 root root  220 Dec 15 10:29 .bash_logout\n-rw-r--r-- 1 root root 3771 Dec 15 10:29 .bashrc\n-rw-r--r-- 1 root root  807 Dec 15 10:29 .profile\n-rw-r--r-- 1 root root   45 Dec 15 10:30 secrets.txt\n-rw-r--r-- 1 root root  123 Dec 15 10:30 users.txt';
      
      case 'pwd':
        return '/root';
      
      case 'whoami':
        return 'root';
      
      case 'cat secrets.txt':
        return 'password=admin123\napi_key=sk-1234567890abcdef\ndatabase_url=mysql://root:password@localhost:3306/sensitive_db\nfake_sensitive_data_here';
      
      case 'cat users.txt':
        return 'admin:x:0:0:Administrator:/root:/bin/bash\nuser1:x:1001:1001::/home/user1:/bin/bash\nservice:x:1002:1002::/home/service:/bin/bash';
      
      case 'ps aux':
        return 'USER       PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\nroot         1  0.0  0.1  19512  1512 ?        Ss   10:29   0:01 /sbin/init\nroot       123  0.0  0.2  12345  2048 ?        S    10:30   0:00 sshd: root@pts/0\nroot       456  0.0  0.1   7890  1024 pts/0    R+   10:31   0:00 ps aux';
      
      case 'uname -a':
        return 'Linux honeypot 5.4.0-91-generic #102-Ubuntu SMP Fri Nov 5 16:31:28 UTC 2021 x86_64 x86_64 x86_64 GNU/Linux';
      
      case 'id':
        return 'uid=0(root) gid=0(root) groups=0(root)';
      
      default:
        return `bash: ${command}: command not found`;
    }
  }

  async logActivity(clientIP, sessionId, payload) {
    const logData = {
      timestamp: new Date().toISOString(),
      ip: clientIP,
      port: this.port.toString(),
      payload: payload,
      attemptCount: await firebaseLogger.getAttemptCount(clientIP, this.port.toString()),
      sessionId: sessionId,
      rawData: payload,
      attack_type: 'pending'
    };

    const docId = await firebaseLogger.saveLog(logData);
    if (docId) {
      const classification = await localAnalyzer.classifyThreat(payload);
      await firebaseLogger.updateAttackType(docId, classification);
      
      // Send alert for post-login activities
      if (classification === 'post-login exploitation') {
        await telegramAlerter.sendAlert(classification, this.port, clientIP, payload, 0);
      }
    }
  }
}

export default SSHHoneypot;