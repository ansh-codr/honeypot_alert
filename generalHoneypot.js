import net from 'net';
import { v4 as uuidv4 } from 'uuid';
import firebaseLogger from './firebase.js';
import localAnalyzer from './gemini.js';
import telegramAlerter from './telegram.js';

class GeneralHoneypot {
  constructor() {
    this.ports = [8080, 8443, 2323, 4445]; // Changed to non-privileged ports
    this.servers = new Map();
    this.attemptCounts = new Map();
  }

  start() {
    this.ports.forEach(port => {
      this.startPortListener(port);
    });
  }

  startPortListener(port) {
    const server = net.createServer((socket) => {
      const clientIP = socket.remoteAddress;
      const sessionId = uuidv4();
      
      console.log(`🔗 Connection to port ${port} from ${clientIP} (Session: ${sessionId})`);

      let dataBuffer = Buffer.alloc(0);

      socket.on('data', (data) => {
        dataBuffer = Buffer.concat([dataBuffer, data]);
        this.handlePortData(port, clientIP, sessionId, data, socket);
      });

      socket.on('error', (error) => {
        console.log(`❌ Port ${port} error from ${clientIP}:`, error.message);
      });

      socket.on('close', () => {
        console.log(`🔚 Port ${port} connection closed: ${clientIP}`);
        if (dataBuffer.length > 0) {
          this.logFinalData(port, clientIP, sessionId, dataBuffer);
        }
      });

      // Send appropriate initial response based on port
      this.sendInitialResponse(port, socket);
    });

    server.on('error', (error) => {
      if (error.code === 'EADDRINUSE') {
        console.error(`❌ General Honeypot: Port ${port} is already in use`);
        console.log('💡 Try running: npm run cleanup-ports');
        process.exit(1);
      } else {
        console.error(`❌ General Honeypot error on port ${port}:`, error.message);
      }
    });

    server.listen(port, '0.0.0.0', () => {
      console.log(`🎯 General Honeypot listening on port ${port}`);
    });

    this.servers.set(port, server);
  }

  async handlePortData(port, clientIP, sessionId, data, socket) {
    const attemptKey = `${clientIP}:${port}`;
    const currentCount = (this.attemptCounts.get(attemptKey) || 0) + 1;
    this.attemptCounts.set(attemptKey, currentCount);

    const dataString = data.toString('utf8');
    const dataHex = data.toString('hex');
    
    console.log(`📡 Port ${port} data from ${clientIP}: ${dataString.substring(0, 100)}...`);

    // Parse specific protocols
    let payload = '';
    let parsedData = {};

    switch (port) {
      case 80:
        payload = this.parseHTTP(dataString);
        parsedData = { protocol: 'HTTP', data: dataString };
        this.sendHTTPResponse(socket, dataString);
        break;
        
      case 443:
        payload = this.parseHTTPS(data);
        parsedData = { protocol: 'HTTPS', data: dataHex };
        this.sendHTTPSResponse(socket);
        break;
        
      case 23:
        payload = this.parseTelnet(dataString);
        parsedData = { protocol: 'Telnet', data: dataString };
        this.sendTelnetResponse(socket, dataString);
        break;
        
      case 445:
        payload = this.parseSMB(data);
        parsedData = { protocol: 'SMB', data: dataHex };
        this.sendSMBResponse(socket);
        break;
        
      default:
        payload = `Raw data on port ${port}: ${dataString}`;
        parsedData = { protocol: 'Unknown', data: dataString };
    }

    // Log to Firebase
    const logData = {
      timestamp: new Date().toISOString(),
      ip: clientIP,
      port: port.toString(),
      payload: payload,
      attemptCount: currentCount,
      sessionId: sessionId,
      rawData: JSON.stringify(parsedData),
      attack_type: 'pending'
    };

    const docId = await firebaseLogger.saveLog(logData);
    if (docId) {
      const classification = await localAnalyzer.classifyThreat(payload);
      await firebaseLogger.updateAttackType(docId, classification);
      
      // Send alert if needed
      if (telegramAlerter.shouldAlert(classification, currentCount)) {
        await telegramAlerter.sendAlert(classification, port, clientIP, payload, currentCount);
      }
    }
  }

  parseHTTP(data) {
    const lines = data.split('\r\n');
    const requestLine = lines[0];
    const headers = lines.slice(1).filter(line => line.includes(':'));
    
    let payload = `HTTP Request: ${requestLine}`;
    
    // Look for common attack patterns
    if (requestLine.includes('..')) {
      payload += ' [Directory Traversal Attempt]';
    }
    if (requestLine.includes('<script>')) {
      payload += ' [XSS Attempt]';
    }
    if (requestLine.includes('union') || requestLine.includes('select')) {
      payload += ' [SQL Injection Attempt]';
    }
    
    // Add important headers
    const userAgent = headers.find(h => h.toLowerCase().startsWith('user-agent:'));
    if (userAgent) {
      payload += ` | ${userAgent}`;
    }
    
    return payload;
  }

  parseHTTPS(data) {
    // HTTPS is encrypted, but we can still analyze the handshake
    if (data[0] === 0x16) { // TLS Handshake
      return 'HTTPS TLS Handshake attempt';
    }
    return `HTTPS encrypted data (${data.length} bytes)`;
  }

  parseTelnet(data) {
    // Remove telnet control characters for readability
    const cleanData = data.replace(/[\x00-\x1F\x7F]/g, '').trim();
    
    if (cleanData) {
      return `Telnet Command: ${cleanData}`;
    }
    
    return 'Telnet connection/negotiation';
  }

  parseSMB(data) {
    // Basic SMB protocol detection
    if (data.includes(Buffer.from('SMB', 'ascii'))) {
      return 'SMB Protocol Communication';
    }
    
    if (data.length > 4) {
      const header = data.slice(0, 4).toString('hex');
      return `SMB Data (Header: ${header})`;
    }
    
    return 'SMB Connection Attempt';
  }

  sendInitialResponse(port, socket) {
    switch (port) {
      case 80:
        // Don't send anything initially for HTTP, wait for request
        break;
        
      case 443:
        // Don't send anything initially for HTTPS
        break;
        
      case 23:
        socket.write('Welcome to Linux Telnet Server\r\nlogin: ');
        break;
        
      case 445:
        // SMB doesn't typically send initial greeting
        break;
    }
  }

  sendHTTPResponse(socket, request) {
    const requestLine = request.split('\r\n')[0];
    const path = requestLine.split(' ')[1] || '/';
    
    let response = '';
    
    if (path === '/admin' || path === '/login') {
      response = `HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n
<!DOCTYPE html>
<html><head><title>Admin Login</title></head>
<body>
<h1>Administrator Login</h1>
<form method="post" action="/login">
<input type="text" name="username" placeholder="Username"><br>
<input type="password" name="password" placeholder="Password"><br>
<input type="submit" value="Login">
</form>
</body></html>`;
    } else {
      response = `HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n
<!DOCTYPE html>
<html><head><title>Web Server</title></head>
<body>
<h1>Welcome to Internal Web Server</h1>
<p>Authorized access only.</p>
<a href="/admin">Admin Panel</a>
</body></html>`;
    }
    
    socket.write(response);
    socket.end();
  }

  sendHTTPSResponse(socket) {
    // Send a basic TLS alert for unsupported handshake
    const tlsAlert = Buffer.from([0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x50]);
    socket.write(tlsAlert);
    socket.end();
  }

  sendTelnetResponse(socket, data) {
    const cleanData = data.replace(/[\x00-\x1F\x7F]/g, '').trim().toLowerCase();
    
    if (cleanData.includes('admin') || cleanData.includes('root')) {
      socket.write('Password: ');
    } else if (cleanData && !cleanData.includes('login')) {
      socket.write('Login incorrect\r\nlogin: ');
    }
  }

  sendSMBResponse(socket) {
    // Send basic SMB negative response
    const smbResponse = Buffer.from([
      0x00, 0x00, 0x00, 0x23, // NetBIOS header
      0xff, 0x53, 0x4d, 0x42, // SMB signature
      0x72, 0x00, 0x00, 0x00, // Command and status
      0x00, 0x00, 0x00, 0x00,
      0x00, 0x00, 0x00, 0x00,
      0x00, 0x00, 0x00, 0x00,
      0x00, 0x00, 0x00, 0x00
    ]);
    
    socket.write(smbResponse);
    socket.end();
  }

  async logFinalData(port, clientIP, sessionId, dataBuffer) {
    if (dataBuffer.length === 0) return;

    const payload = `Final data dump for port ${port}: ${dataBuffer.toString('utf8', 0, 100)}...`;
    const logData = {
      timestamp: new Date().toISOString(),
      ip: clientIP,
      port: port.toString(),
      payload: payload,
      attemptCount: await firebaseLogger.getAttemptCount(clientIP, port.toString()),
      sessionId: sessionId,
      rawData: dataBuffer.toString('hex'),
      attack_type: 'pending'
    };

    const docId = await firebaseLogger.saveLog(logData);
    if (docId) {
      const classification = await localAnalyzer.classifyThreat(payload);
      await firebaseLogger.updateAttackType(docId, classification);
    }
  }

  stop() {
    this.servers.forEach((server, port) => {
      server.close(() => {
        console.log(`🛑 General honeypot stopped on port ${port}`);
      });
    });
    this.servers.clear();
  }
}

export default GeneralHoneypot;