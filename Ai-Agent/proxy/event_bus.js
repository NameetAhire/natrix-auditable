// ═══════════════════════════════════════════════════════════════════════════════
// NETGUARD ENTERPRISE SOC — ASYNCHRONOUS EVENT BUS (event_bus.js)
// Provides decoupled Pub/Sub event broadcasting across AI Agents, Log Parsers,
// Detection Engines, and Containment Handlers (Supports Redis Pub/Sub with local fallback).
// ═══════════════════════════════════════════════════════════════════════════════

const EventEmitter = require('events');

class SOCEventBus extends EventEmitter {
  constructor() {
    super();
    this.redisClient = null;
    this.isRedisConnected = false;
    this.channelListeners = new Map();

    this.initRedisConnection();
  }

  initRedisConnection() {
    const redisHost = process.env.REDIS_HOST || '127.0.0.1';
    const redisPort = parseInt(process.env.REDIS_PORT || '6379', 10);

    try {
      // Optional redis package if installed
      const redis = require('redis');
      const client = redis.createClient({ url: `redis://${redisHost}:${redisPort}` });
      
      client.on('connect', () => {
        console.log(`[Event Bus] Connected to Redis at ${redisHost}:${redisPort}`);
        this.isRedisConnected = true;
      });

      client.on('error', (err) => {
        if (this.isRedisConnected) {
          console.warn('[Event Bus] Redis connection lost, switching to Local EventEmitter fallback.');
        }
        this.isRedisConnected = false;
      });

      client.connect().catch(() => {
        // Fallback silently to local event emitter if Redis is not running locally
      });

      this.redisClient = client;
    } catch (e) {
      // redis package not installed or failed to initialize — fallback to EventEmitter
      console.log('[Event Bus] Running on High-Performance Local Event Bus (EventEmitter Mode).');
    }
  }

  /**
   * Publishes a security telemetry event to the bus.
   */
  async publishTelemetry(telemetryEvent) {
    const channel = 'soc:telemetry';
    const payload = JSON.stringify(telemetryEvent);

    this.emit(channel, telemetryEvent);

    if (this.isRedisConnected && this.redisClient) {
      try {
        await this.redisClient.publish(channel, payload);
      } catch (e) {
        // Fallback handled locally
      }
    }
  }

  /**
   * Publishes a threat detection alert.
   */
  async publishAlert(alertEvent) {
    const channel = 'soc:alerts';
    this.emit(channel, alertEvent);

    if (this.isRedisConnected && this.redisClient) {
      try {
        await this.redisClient.publish(channel, JSON.stringify(alertEvent));
      } catch (e) {}
    }
  }

  /**
   * Subscribes a handler to a specific event channel.
   */
  subscribe(channel, callback) {
    this.on(channel, callback);
    console.log(`[Event Bus] Subscribed agent/handler to channel: ${channel}`);
  }
}

// Singleton Event Bus Instance
const eventBus = new SOCEventBus();

module.exports = eventBus;
