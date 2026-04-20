import net from 'net';
import { v4 as uuidv4 } from 'uuid';
import firebaseLogger from './firebase.js';
import localAnalyzer from './gemini.js';
import telegramAlerter from './telegram.js';

class MySQLHoneypot {
  constructor() {
    this.port = 3307; // Changed from 3306 to avoid permission issues
    this.server = null;
    this.attemptCounts = new Map();
  }

  start() {
    this.server = net.createServer((socket) => {
      const clientIP = socket.remoteAddress;
      const sessionId = uuidv4();
      
      console.log(`🔗 MySQL connection from ${clientIP} (Session: ${sessionId})`);

      // Send initial handshake packet
      this.sendHandshake(socket);

      socket.on('data', (data) => {
        this.handleClientData(data, socket, clientIP, sessionId);
      });

      socket.on('error', (error) => {
        console.log(`❌ MySQL socket error from ${clientIP}:`, error.message);
      });

      socket.on('close', () => {
        console.log(`🔚 MySQL connection closed: ${clientIP}`);
      });
    });

    this.server.on('error', (error) => {
      if (error.code === 'EADDRINUSE') {
        console.error(`❌ MySQL Honeypot: Port ${this.port} is already in use`);
        console.log('💡 Try running: npm run cleanup-ports');
        process.exit(1);
      } else {
        console.error(`❌ MySQL Honeypot error:`, error.message);
      }
    });

    this.server.listen(this.port, '0.0.0.0', () => {
      console.log(`🎯 MySQL Honeypot listening on port ${this.port}`);
    });
  }

  sendHandshake(socket) {
    // Simplified MySQL handshake packet
    const serverVersion = 'MySQL-5.7.34-honeypot';
    const handshake = Buffer.alloc(128);
    
    let offset = 0;
    handshake.writeUInt8(10, offset++); // Protocol version
    
    // Server version (null-terminated)
    Buffer.from(serverVersion).copy(handshake, offset);
    offset += serverVersion.length;
    handshake.writeUInt8(0, offset++); // Null terminator
    
    // Connection ID
    handshake.writeUInt32LE(1234, offset);
    offset += 4;
    
    // Auth plugin data (8 bytes)
    Buffer.from('12345678').copy(handshake, offset);
    offset += 8;
    
    handshake.writeUInt8(0, offset++); // Filler
    
    // Capability flags (2 bytes)
    handshake.writeUInt16LE(0xf7ff, offset);
    offset += 2;
    
    // Create packet header
    const packetLength = offset;
    const packet = Buffer.alloc(packetLength + 4);
    packet.writeUIntLE(packetLength, 0, 3); // Packet length
    packet.writeUInt8(0, 3); // Packet number
    handshake.copy(packet, 4, 0, offset);
    
    socket.write(packet);
  }

  async handleClientData(data, socket, clientIP, sessionId) {
    try {
      if (data.length < 4) return;
      
      const packetLength = data.readUIntLE(0, 3);
      const packetNumber = data.readUInt8(3);
      const payload = data.slice(4);
      
      // Try to parse login attempt
      if (payload.length > 32) {
        const loginInfo = this.parseLoginAttempt(payload);
        if (loginInfo) {
          await this.handleLogin(clientIP, sessionId, loginInfo, socket);
          return;
        }
      }
      
      // Try to parse SQL query
      if (payload.length > 1 && payload.readUInt8(0) === 0x03) {
        const query = payload.slice(1).toString('utf8');
        await this.handleQuery(clientIP, sessionId, query, socket);
        return;
      }
      
      // Log raw data for analysis
      await this.logRawData(clientIP, sessionId, data);
      
    } catch (error) {
      console.log(`❌ MySQL data parsing error from ${clientIP}:`, error.message);
    }
  }

  parseLoginAttempt(payload) {
    try {
      let offset = 4; // Skip capability flags
      offset += 4; // Skip max packet size
      offset += 1; // Skip charset
      offset += 23; // Skip reserved bytes
      
      // Read username (null-terminated)
      const usernameStart = offset;
      while (offset < payload.length && payload[offset] !== 0) offset++;
      const username = payload.slice(usernameStart, offset).toString('utf8');
      offset++; // Skip null terminator
      
      if (offset >= payload.length) return null;
      
      // Read password length
      const passwordLength = payload.readUInt8(offset++);
      
      if (offset + passwordLength > payload.length) return null;
      
      // Read password
      const password = payload.slice(offset, offset + passwordLength).toString('utf8');
      
      return { username, password };
    } catch (error) {
      return null;
    }
  }

  async handleLogin(clientIP, sessionId, { username, password }, socket) {
    const attemptKey = `${clientIP}:${this.port}`;
    const currentCount = (this.attemptCounts.get(attemptKey) || 0) + 1;
    this.attemptCounts.set(attemptKey, currentCount);

    console.log(`🔑 MySQL login attempt from ${clientIP}: ${username}/${password}`);

    const payload = `MySQL Login - Username: ${username}, Password: ${password}`;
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

    // Send fake OK packet
    this.sendOKPacket(socket);
  }

  async handleQuery(clientIP, sessionId, query, socket) {
    console.log(`💾 MySQL query from ${clientIP}: ${query}`);

    const payload = `MySQL Query: ${query}`;
    const logData = {
      timestamp: new Date().toISOString(),
      ip: clientIP,
      port: this.port.toString(),
      payload: payload,
      attemptCount: await firebaseLogger.getAttemptCount(clientIP, this.port.toString()),
      sessionId: sessionId,
      rawData: query,
      attack_type: 'pending'
    };

    const docId = await firebaseLogger.saveLog(logData);
    if (docId) {
      const classification = await localAnalyzer.classifyThreat(payload);
      await firebaseLogger.updateAttackType(docId, classification);
      
      // Check for SQL injection patterns
      if (this.isSQLInjectionAttempt(query)) {
        await telegramAlerter.sendAlert('sql-injection', this.port, clientIP, payload, 0);
      }
    }

    // Send fake result set
    this.sendFakeResultSet(socket, query);
  }

  async logRawData(clientIP, sessionId, data) {
    const payload = `MySQL Raw Data: ${data.toString('hex').substring(0, 100)}...`;
    const logData = {
      timestamp: new Date().toISOString(),
      ip: clientIP,
      port: this.port.toString(),
      payload: payload,
      attemptCount: await firebaseLogger.getAttemptCount(clientIP, this.port.toString()),
      sessionId: sessionId,
      rawData: data.toString('hex'),
      attack_type: 'pending'
    };

    const docId = await firebaseLogger.saveLog(logData);
    if (docId) {
      const classification = await localAnalyzer.classifyThreat(payload);
      await firebaseLogger.updateAttackType(docId, classification);
    }
  }

  sendOKPacket(socket) {
    // MySQL OK packet
    const okPacket = Buffer.alloc(11);
    okPacket.writeUIntLE(7, 0, 3); // Packet length
    okPacket.writeUInt8(2, 3); // Packet number
    okPacket.writeUInt8(0x00, 4); // OK packet header
    okPacket.writeUInt8(0, 5); // Affected rows
    okPacket.writeUInt8(0, 6); // Insert ID
    okPacket.writeUInt16LE(0x0002, 7); // Server status
    okPacket.writeUInt16LE(0, 9); // Warning count
    
    socket.write(okPacket);
  }

  sendFakeResultSet(socket, query) {
    const lowerQuery = query.toLowerCase();
    
    if (lowerQuery.includes('select')) {
      // Send fake result for SELECT queries
      const columns = ['id', 'name', 'email'];
      const rows = [
        ['1', 'admin', 'admin@company.com'],
        ['2', 'user1', 'user1@company.com'],
        ['3', 'service', 'service@company.com']
      ];
      
      this.sendResultSetPackets(socket, columns, rows);
    } else {
      // Send OK packet for other queries
      this.sendOKPacket(socket);
    }
  }

  sendResultSetPackets(socket, columns, rows) {
    // Simplified result set implementation
    // Column count packet
    const colCountPacket = Buffer.alloc(5);
    colCountPacket.writeUIntLE(1, 0, 3);
    colCountPacket.writeUInt8(1, 3);
    colCountPacket.writeUInt8(columns.length, 4);
    socket.write(colCountPacket);
    
    // Column definition packets (simplified)
    columns.forEach((col, index) => {
      const colPacket = Buffer.alloc(50);
      colPacket.writeUIntLE(46, 0, 3);
      colPacket.writeUInt8(2 + index, 3);
      Buffer.from(col).copy(colPacket, 4);
      socket.write(colPacket);
    });
    
    // EOF packet
    const eofPacket = Buffer.alloc(9);
    eofPacket.writeUIntLE(5, 0, 3);
    eofPacket.writeUInt8(2 + columns.length, 3);
    eofPacket.writeUInt8(0xfe, 4);
    socket.write(eofPacket);
    
    // Send OK packet to finish
    this.sendOKPacket(socket);
  }

  isSQLInjectionAttempt(query) {
    const injectionPatterns = [
      /union\s+select/i,
      /or\s+1\s*=\s*1/i,
      /'\s*or\s*'/i,
      /drop\s+table/i,
      /information_schema/i,
      /load_file/i,
      /into\s+outfile/i
    ];
    
    return injectionPatterns.some(pattern => pattern.test(query));
  }
}

export default MySQLHoneypot;