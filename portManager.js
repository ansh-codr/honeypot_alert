import { exec } from 'child_process';
import { promisify } from 'util';

const execAsync = promisify(exec);

class PortManager {
  constructor() {
    this.managedPorts = [2222, 2121, 3307, 8080, 8443, 2323, 4445];
  }

  async checkPortsInUse() {
    const portsInUse = [];
    
    for (const port of this.managedPorts) {
      try {
        const isInUse = await this.isPortInUse(port);
        if (isInUse) {
          portsInUse.push(port);
        }
      } catch (error) {
        console.log(`⚠️  Could not check port ${port}: ${error.message}`);
      }
    }
    
    return portsInUse;
  }

  async isPortInUse(port) {
    try {
      // Check if port is in use on Windows
      const { stdout } = await execAsync(`netstat -ano | findstr :${port}`);
      return stdout.trim().length > 0;
    } catch (error) {
      // If netstat fails, assume port is free
      return false;
    }
  }

  async killProcessesOnPorts(ports) {
    console.log(`🔄 Attempting to free ports: ${ports.join(', ')}`);
    
    for (const port of ports) {
      try {
        // Find processes using the port
        const { stdout } = await execAsync(`netstat -ano | findstr :${port}`);
        const lines = stdout.trim().split('\n');
        
        const pids = new Set();
        for (const line of lines) {
          const parts = line.trim().split(/\s+/);
          const pid = parts[parts.length - 1];
          if (pid && pid !== '0' && !isNaN(pid)) {
            pids.add(pid);
          }
        }
        
        // Kill each process
        for (const pid of pids) {
          try {
            await execAsync(`taskkill /F /PID ${pid}`);
            console.log(`✅ Killed process ${pid} using port ${port}`);
          } catch (killError) {
            console.log(`⚠️  Could not kill process ${pid}: ${killError.message}`);
          }
        }
        
        // Wait a moment for the port to be freed
        await new Promise(resolve => setTimeout(resolve, 1000));
        
      } catch (error) {
        console.log(`⚠️  Could not free port ${port}: ${error.message}`);
      }
    }
  }

  async ensurePortsAvailable() {
    console.log('🔍 Checking port availability...');
    
    const portsInUse = await this.checkPortsInUse();
    
    if (portsInUse.length > 0) {
      console.log(`⚠️  Ports in use: ${portsInUse.join(', ')}`);
      console.log('🔄 Attempting to free ports...');
      
      await this.killProcessesOnPorts(portsInUse);
      
      // Double-check ports are now free
      const stillInUse = await this.checkPortsInUse();
      if (stillInUse.length > 0) {
        console.log(`❌ Could not free ports: ${stillInUse.join(', ')}`);
        console.log('💡 Please manually stop processes using these ports or restart your system');
        return false;
      }
    }
    
    console.log('✅ All ports are available');
    return true;
  }
}

export default new PortManager();