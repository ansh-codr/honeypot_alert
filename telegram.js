import TelegramBotAPI from 'node-telegram-bot-api';

class TelegramAlerter {
  constructor() {
    this.token = process.env.TELEGRAM_BOT_TOKEN || '';
    this.chatId = process.env.TELEGRAM_CHAT_ID || '';
    this.bot = new TelegramBotAPI(this.token, { polling: false });
    this.alertQueue = [];
    this.isProcessing = false;
    this.lastAlertTime = new Map(); // Rate limiting per IP
    this.alertCooldown = 30000; // 30 seconds between alerts per IP
  }

  async sendAlert(type, port, ip, payload, attemptCount = 0) {
    // Rate limiting check
    const alertKey = `${ip}:${port}`;
    const now = Date.now();
    const lastAlert = this.lastAlertTime.get(alertKey);
    
    if (lastAlert && (now - lastAlert) < this.alertCooldown) {
      console.log(`⏰ Alert rate limited for ${alertKey}`);
      return;
    }

    const alertMessage = this.formatAlert(type, port, ip, payload, attemptCount);
    
    try {
      await this.bot.sendMessage(this.chatId, alertMessage, {
        parse_mode: 'HTML',
        disable_web_page_preview: true
      });
      
      this.lastAlertTime.set(alertKey, now);
      console.log(`📱 Telegram alert sent: ${type} from ${ip}:${port}`);
    } catch (error) {
      console.error('❌ Telegram alert error:', error.message);
      
      // Add to queue for retry
      this.alertQueue.push({ type, port, ip, payload, attemptCount });
      this.processQueue();
    }
  }

  formatAlert(type, port, ip, payload, attemptCount) {
    const timestamp = new Date().toISOString();
    const riskLevel = this.getRiskLevel(type, attemptCount);
    
    return `
🚨 <b>ShadowMesh Security Alert</b>

🔥 <b>Risk Level:</b> ${riskLevel}
⚡ <b>Attack Type:</b> ${type}
🌐 <b>Target Port:</b> ${port}
🔍 <b>Source IP:</b> <code>${ip}</code>
📊 <b>Attempt Count:</b> ${attemptCount}
⏰ <b>Timestamp:</b> ${timestamp}

📝 <b>Details:</b>
<pre>${payload.substring(0, 200)}${payload.length > 200 ? '...' : ''}</pre>

#ShadowMesh #CyberSecurity #ThreatDetection
    `.trim();
  }

  getRiskLevel(type, attemptCount) {
    if (type === 'post-login exploitation') return '🔴 CRITICAL';
    if (attemptCount > 10 || type === 'sql-injection') return '🔴 CRITICAL';
    if (attemptCount > 5 || type === 'web-attack') return '🟠 HIGH';
    if (type === 'brute-force' && attemptCount > 3) return '🟡 MEDIUM';
    return '🟢 LOW';
  }

  async processQueue() {
    if (this.isProcessing || this.alertQueue.length === 0) return;
    
    this.isProcessing = true;
    
    while (this.alertQueue.length > 0) {
      const alert = this.alertQueue.shift();
      try {
        await this.sendAlert(alert.type, alert.port, alert.ip, alert.payload, alert.attemptCount);
        await new Promise(resolve => setTimeout(resolve, 1000)); // Rate limiting
      } catch (error) {
        console.error('❌ Queue processing error:', error.message);
        break;
      }
    }
    
    this.isProcessing = false;
  }

  // Alert conditions
  shouldAlert(type, attemptCount) {
    // Always alert for critical activities
    if (type === 'post-login exploitation' || type === 'sql-injection') {
      return true;
    }
    
    // Alert for high attempt counts
    if (attemptCount > 5) {
      return true;
    }
    
    // Alert for web attacks
    if (type === 'web-attack') {
      return true;
    }
    
    return false;
  }
}

export default new TelegramAlerter();