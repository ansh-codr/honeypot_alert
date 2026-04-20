# ShadowMesh - Advanced Cybersecurity Honeypot System

ShadowMesh is a comprehensive, modular honeypot-based cybersecurity system designed to simulate vulnerable services, track malicious activities, and provide real-time threat analysis and alerting.

## 🎯 Features

### Honeypot Services
- **SSH Honeypot (Port 2222)**: Simulates SSH server with deceptive trap after 5 failed attempts
- **FTP Honeypot (Port 21)**: Fake FTP server with login tracking and file operations
- **MySQL Honeypot (Port 3306)**: Database honeypot with query logging and SQL injection detection
- **General Port Honeypots**: HTTP (80), HTTPS (443), Telnet (23), SMB (445)

### Advanced Analytics
- **Firebase Firestore Integration**: Cloud-based logging with real-time access
- **AI Threat Classification**: Gemini API integration for intelligent threat categorization
- **Real-time Alerts**: Telegram notifications for high-risk security events
- **Comprehensive Logging**: Every connection, attempt, command, and payload tracked

### Security Features
- **Deceptive Responses**: Realistic fake responses to maintain attacker engagement
- **Session Tracking**: UUID-based session management for attack correlation
- **Attempt Counting**: Per-IP attempt tracking across all services
- **Pattern Recognition**: Automated detection of common attack vectors

## 🚀 Quick Start

### Prerequisites
1. **Node.js** (v16 or higher)
2. **Firebase Project** with Firestore enabled
3. **Gemini API Key** (optional, has fallback)
4. **Telegram Bot Token** and Chat ID

### Installation

1. **Install Dependencies**
   ```bash
   npm install
   ```

2. **Firebase Setup**
   - Go to [Firebase Console](https://console.firebase.google.com)
   - Create a new project or select existing one
   - Enable Firestore Database
   - Go to Project Settings > Service Accounts
   - Generate new private key
   - Save as `serviceAccountKey.json` in project root

3. **Environment Variables**
   Create a `.env` file (optional):
   ```bash
   GEMINI_API_KEY=your_gemini_api_key_here
   TELEGRAM_CHAT_ID=your_telegram_chat_id_here
   ```

### Running ShadowMesh

**Start the system:**
```bash
npm start
# or
node index.js
```

**Run tests:**
```bash
npm test
# or
node test.js
```

## 🔧 Configuration

### Firebase Setup Details
1. Visit [Firebase Console](https://console.firebase.google.com)
2. Create project → Project Settings → Service Accounts
3. Click "Generate new private key"
4. Save the JSON file as `serviceAccountKey.json` in your project root

### Telegram Setup
1. Create a bot: Message [@BotFather](https://t.me/botfather) on Telegram
2. Send `/newbot` and follow instructions
3. Get your bot token
4. Get your chat ID: Message [@userinfobot](https://t.me/userinfobot)
5. Update the chat ID in `telegram.js` or set `TELEGRAM_CHAT_ID` environment variable

### Gemini API Setup (Optional)
1. Visit [Google AI Studio](https://makersuite.google.com/app/apikey)
2. Create API key
3. Set `GEMINI_API_KEY` environment variable or update `gemini.js`

## 📊 System Architecture

```
ShadowMesh/
├── index.js              # Main application entry point
├── firebase.js           # Firestore logging and data management
├── gemini.js            # AI threat classification
├── telegram.js          # Alert system
├── honeypot.js          # SSH honeypot implementation
├── ftpHoneypot.js       # FTP honeypot implementation
├── mysqlHoneypot.js     # MySQL honeypot implementation
├── generalHoneypot.js   # Multi-port honeypot (HTTP/HTTPS/Telnet/SMB)
├── test.js              # Comprehensive test suite
└── serviceAccountKey.json # Firebase credentials (you create this)
```

## 🎭 Honeypot Behaviors

### SSH Honeypot (Port 2222)
- Rejects first 4 login attempts
- Activates "deceptive trap" after 5th attempt
- Provides fake shell with realistic responses:
  - `ls` → Shows fake files including `secrets.txt`
  - `cat secrets.txt` → Reveals fake sensitive data
  - `whoami` → Returns `root`
  - `pwd` → Returns `/root`

### FTP Honeypot (Port 21)
- Accepts `testuser/testpass` credentials
- Shows fake directory listings
- Allows fake file uploads/downloads
- Tracks all FTP commands and data transfers

### MySQL Honeypot (Port 3306)
- Sends realistic MySQL handshake
- Accepts connections and login attempts
- Returns fake query results
- Detects SQL injection patterns

### General Honeypots
- **HTTP (80)**: Serves fake admin panels and login pages
- **HTTPS (443)**: TLS handshake simulation
- **Telnet (23)**: Interactive fake login prompts
- **SMB (445)**: SMB protocol responses

## 📝 Logging Format

Each activity generates a structured log entry:

```json
{
  "timestamp": "2024-01-15T10:30:00.000Z",
  "ip": "192.168.1.100",
  "port": "2222",
  "payload": "Username: admin, Password: password123",
  "attemptCount": 3,
  "sessionId": "uuid-here",
  "rawData": "{\"username\":\"admin\",\"password\":\"password123\"}",
  "attack_type": "brute-force"
}
```

## 🤖 AI Classification

Gemini API classifies activities into:
- **brute-force**: Login attempts, password guessing
- **reconnaissance**: Port scanning, information gathering
- **post-login exploitation**: Command execution, file access

Fallback rules apply when API is unavailable.

## 📱 Alert System

Telegram alerts trigger for:
- More than 5 failed attempts from same IP
- Successful fake logins
- Post-login exploitation detected
- SQL injection attempts

Alert format includes:
- Risk level (LOW/MEDIUM/HIGH/CRITICAL)
- Attack type and details
- Source IP and target port
- Timestamp and attempt count

## 🧪 Testing

The included test suite validates:
- All honeypot services respond correctly
- Logging functionality works
- Deceptive behaviors activate properly
- Network connectivity on all ports

Run with: `npm test`

## 🔒 Security Considerations

- **Isolation**: Run in isolated environment/VM
- **Firewall**: Configure proper network segmentation
- **Monitoring**: Monitor honeypot system itself for compromise
- **Legal**: Ensure compliance with local laws regarding honeypots

## 🐛 Troubleshooting

### Common Issues

1. **Firebase Connection Failed**
   - Verify `serviceAccountKey.json` exists and is valid
   - Check Firestore is enabled in Firebase console
   - Ensure correct project ID in service account key

2. **Port Already in Use**
   - Check if services are running on target ports
   - Use `netstat -tulpn` to identify conflicting processes
   - Consider changing ports in individual honeypot files

3. **Telegram Alerts Not Working**
   - Verify bot token is correct
   - Ensure chat ID is accurate (message @userinfobot)
   - Check bot has permission to send messages

4. **Gemini API Errors**
   - Verify API key is correct
   - Check API quotas and billing
   - System falls back to rule-based classification

## 📈 Monitoring Dashboard

Access Firebase Console to view:
- Real-time attack logs
- Geographic attack distribution
- Attack pattern trends
- Most targeted services

## 🤝 Contributing

1. Fork the repository
2. Create feature branch
3. Add tests for new functionality
4. Submit pull request

## 📄 License

MIT License - see LICENSE file for details.

## ⚠️ Disclaimer

This tool is for educational and authorized security testing purposes only. Users are responsible for compliance with applicable laws and regulations.