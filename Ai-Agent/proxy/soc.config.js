// ═══════════════════════════════════════════════════════════════════════════════
// NETGUARD AI — AUTONOMOUS SOC-AS-A-SERVICE CONFIGURATION (soc.config.js)
// Customize your AI models, agent pipeline steps, guardrails, and target routes here.
// ═══════════════════════════════════════════════════════════════════════════════

module.exports = {
  // Service Information
  serviceName: "NetGuard Autonomous SOC-as-a-Service",
  version: "2.5.0",

  // Target Application to Protect
  targetUrl: process.env.WEBAPP_URL || "http://localhost:3001",
  proxyPort: process.env.PORT || 3000,

  // AI Model & Provider Settings
  // Supported providers: "openai", "groq", "gemini", "custom", "auto"
  ai: {
    provider: process.env.AI_PROVIDER || "openai",
    model: process.env.AI_MODEL || "gpt-4o-mini",
    temperature: 0.1,
    maxTokens: 1000,
    customApiUrl: process.env.CUSTOM_API_URL || "https://api.custom.ai",
    customProjectId: process.env.CUSTOM_PROJECT_ID || "",
    customApiKey: process.env.CUSTOM_API_KEY || "",
  },

  // Constitution / Behavioral Guardrails
  // Adaptive Memory Settings
  memory: {
    maxSignatures: 500,
    enableSubnetBlacklisting: true,
    enableUABlacklisting: true,
    enableHoneypotMode: true,
    autoWipeOnRestart: false, // Set to true to reset memory on restart
  },

  // Custom Security Policies (Developer Override)
  customPolicies: [
    { id: "POL-001", name: "Strict Login Guard", endpoint: "/api/login", maxReqPerMin: 5 },
    { id: "POL-002", name: "Strict Admin Path Block", pathContains: "/admin", action: "BLOCK" },
  ]
};
