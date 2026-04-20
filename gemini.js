// Simplified classifier without external API dependency
class LocalThreatAnalyzer {
  constructor() {
    console.log('🤖 Local threat analyzer initialized (Gemini API disabled)');
  }

  async classifyThreat(payload) {
    return this.fallbackClassification(payload);
  }

  fallbackClassification(payload) {
    const lowerPayload = payload.toLowerCase();
    
    // Brute-force indicators
    if (lowerPayload.includes('password') || lowerPayload.includes('login') || 
        lowerPayload.includes('username') || lowerPayload.includes('auth')) {
      return 'brute-force';
    }
    
    // Post-login exploitation indicators
    if (lowerPayload.includes('command:') || lowerPayload.includes('exec') || 
        lowerPayload.includes('shell') || lowerPayload.includes('cat ') || 
        lowerPayload.includes('ls ') || lowerPayload.includes('pwd') ||
        lowerPayload.includes('whoami') || lowerPayload.includes('uname')) {
      return 'post-login exploitation';
    }
    
    // SQL injection and queries
    if (lowerPayload.includes('select') || lowerPayload.includes('query:') || 
        lowerPayload.includes('database') || lowerPayload.includes('table') ||
        lowerPayload.includes('union') || lowerPayload.includes('drop')) {
      return 'sql-injection';
    }

    // HTTP/Web attacks
    if (lowerPayload.includes('http') || lowerPayload.includes('get ') || 
        lowerPayload.includes('post ') || lowerPayload.includes('<script>') ||
        lowerPayload.includes('..')) {
      return 'web-attack';
    }
    
    // Default to reconnaissance
    return 'reconnaissance';
  }
}

export default new LocalThreatAnalyzer();