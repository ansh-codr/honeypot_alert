import admin from 'firebase-admin';
import fs from 'fs';

class FirebaseLogger {
  constructor() {
    this.db = null;
    this.initializeFirebase();
  }

  async initializeFirebase() {
    try {
      // Check if service account key exists
      if (!fs.existsSync('./serviceAccountKey.json')) {
        console.error('❌ Firebase: serviceAccountKey.json not found. Please add your Firebase service account key.');
        console.log('📝 Instructions: Download from Firebase Console > Project Settings > Service Accounts > Generate New Private Key');
        return;
      }

      const serviceAccount = JSON.parse(fs.readFileSync('./serviceAccountKey.json', 'utf8'));
      
      admin.initializeApp({
        credential: admin.credential.cert(serviceAccount)
      });

      this.db = admin.firestore();
      console.log('✅ Firebase: Successfully initialized');
    } catch (error) {
      console.error('❌ Firebase initialization error:', error.message);
    }
  }

  async saveLog(logData) {
    if (!this.db) {
      console.error('❌ Firebase: Database not initialized - logging to console');
      console.log('📝 Local Log:', JSON.stringify(logData, null, 2));
      return false;
    }

    try {
      const docRef = await this.db.collection('logs').add({
        ...logData,
        created_at: admin.firestore.FieldValue.serverTimestamp()
      });
      
      console.log(`📝 Log saved: ${docRef.id} - ${logData.ip}:${logData.port} [${logData.attack_type}]`);
      return docRef.id;
    } catch (error) {
      console.error('❌ Firebase save error:', error.message);
      console.log('📝 Fallback Log:', JSON.stringify(logData, null, 2));
      
      // Retry mechanism
      try {
        console.log('🔄 Retrying Firebase save...');
        const retryRef = await this.db.collection('logs').add(logData);
        console.log(`✅ Retry successful: ${retryRef.id}`);
        return retryRef.id;
      } catch (retryError) {
        console.error('❌ Firebase retry failed:', retryError.message);
        return false;
      }
    }
  }

  async updateAttackType(docId, attackType) {
    if (!this.db) return false;

    try {
      await this.db.collection('logs').doc(docId).update({
        attack_type: attackType,
        analyzed_at: admin.firestore.FieldValue.serverTimestamp()
      });
      console.log(`🤖 Classified: ${docId} -> ${attackType}`);
      return true;
    } catch (error) {
      console.error('❌ Firebase update error:', error.message);
      return false;
    }
  }

  async getAttemptCount(ip, port) {
    if (!this.db) return 0;

    try {
      const snapshot = await this.db.collection('logs')
        .where('ip', '==', ip)
        .where('port', '==', port)
        .get();
      
      return snapshot.size;
    } catch (error) {
      console.error('❌ Firebase count error:', error.message);
      return 0;
    }
  }
}

export default new FirebaseLogger();