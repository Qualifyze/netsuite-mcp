#!/usr/bin/env node

import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { ListToolsRequestSchema, CallToolRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import { OAuthManager } from './oauth/manager.js';
import { writePrivateAtomic } from './oauth/sessionStorage.js';
import { NetSuiteMCPTools } from './mcp/tools.js';
import { fileURLToPath } from 'url';
import { dirname, join } from 'path';
import { homedir } from 'os';
import { readFile } from 'fs/promises';

// Get the directory where the script is located
const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
// Tool list shipped with the package, used before the first successful fetch.
// Refresh it by copying ~/.netsuite-mcp/<account>/tools.json over this file.
const TOOLS_SNAPSHOT = join(__dirname, 'mcp', 'tools.snapshot.json');

// Give the OAuth callback this long to land before the authenticate call returns
// "pending". ponytail: fixed 45s, under the common 60s MCP client request timeout.
const AUTH_WAIT_MS = 45 * 1000;

const AUTH_TOOL = {
  name: 'netsuite_authenticate',
  description: 'Log in to NetSuite (opens a browser). Run this when a NetSuite tool says you are not authenticated. If NETSUITE_ACCOUNT_ID and NETSUITE_CLIENT_ID environment variables are set, they will be used automatically.',
  inputSchema: {
    type: 'object',
    properties: {
      accountId: {
        type: 'string',
        description: 'NetSuite Account ID (e.g., 1234567 or 1234567_SB1 for sandbox). Optional if NETSUITE_ACCOUNT_ID env var is set.'
      },
      clientId: {
        type: 'string',
        description: 'OAuth 2.0 Client ID from NetSuite integration record. Optional if NETSUITE_CLIENT_ID env var is set.'
      }
    },
    required: []
  }
};

const LOGOUT_TOOL = {
  name: 'netsuite_logout',
  description: 'Clear NetSuite authentication session and logout',
  inputSchema: { type: 'object', properties: {} }
};

/**
 * NetSuite MCP Server
 * Provides NetSuite tools to Claude Code via MCP protocol with OAuth 2.0 PKCE authentication
 */
class NetSuiteMCPServer {
  constructor() {
    // One sessions dir per account so prod and sandbox instances don't overwrite
    // each other's tokens. Lives in the home dir, not the install dir, so a new
    // npx pin or a cache cleanup doesn't log the user out.
    const account = (process.env.NETSUITE_ACCOUNT_ID || 'default').replace(/[^\w-]/g, '_');
    const sessionsPath = join(process.env.NETSUITE_SESSIONS_DIR || join(homedir(), '.netsuite-mcp'), account);
    this.toolsFile = join(sessionsPath, 'tools.json');
    this.authPending = null;
    this.refreshing = null;

    // Get callback port from environment or use default
    const callbackPort = parseInt(process.env.OAUTH_CALLBACK_PORT || '55182', 10);

    this.oauthManager = new OAuthManager({
      storagePath: sessionsPath,
      callbackPort
    });

    this.mcpTools = new NetSuiteMCPTools(this.oauthManager);
    this.isAuthenticated = false;

    // Create MCP server
    this.server = new Server({
      name: 'netsuite-mcp',
      version: '1.0.0',
    }, {
      capabilities: {
        tools: { listChanged: true }
      }
    });

    // Note: Handlers will be set up after server starts
  }

  /**
   * Setup MCP protocol handlers
   */
  setupHandlers() {
    // Always list the full NetSuite tool set, logged in or not. Claude Desktop
    // does not re-fetch tools mid-session, so the list must never depend on auth
    // state. Calls made before login return a "run netsuite_authenticate" error.
    this.server.setRequestHandler(ListToolsRequestSchema, async () => {
      this.isAuthenticated = await this.oauthManager.hasValidSession();
      let tools = await this.cachedTools();

      if (this.isAuthenticated) {
        if (tools.length) {
          // Serve the saved list now; refresh it in the background so a slow or
          // failing NetSuite call can't stall or empty tools/list.
          this.refreshTools().catch(e => console.error('⚠️  Background tool refresh failed:', e.message));
        } else {
          tools = await this.refreshTools().catch(e => {
            console.error('❌ Error fetching tools:', e.message);
            return [];
          });
        }
      }

      return { tools: [...tools, AUTH_TOOL, LOGOUT_TOOL] };
    });

    // Handle tool execution
    this.server.setRequestHandler(CallToolRequestSchema, async (request) => {
      const { name, arguments: args } = request.params;

      try {
        // Handle authentication tool
        if (name === 'netsuite_authenticate') {
          return await this.handleAuthentication(args);
        }

        // Handle logout tool
        if (name === 'netsuite_logout') {
          return await this.handleLogout();
        }

        // Check authentication for NetSuite tools
        this.isAuthenticated = await this.oauthManager.hasValidSession();
        if (!this.isAuthenticated) {
          return {
            content: [
              {
                type: 'text',
                text: '❌ Not authenticated with NetSuite. Call netsuite_authenticate (no arguments needed when ' +
                      'NETSUITE_ACCOUNT_ID and NETSUITE_CLIENT_ID are set), let the user finish the browser login, ' +
                      'then retry this same tool.'
              }
            ],
            isError: true
          };
        }

        // Execute NetSuite tool
        console.error(`\n🔧 Executing NetSuite tool: ${name}`);
        const result = await this.mcpTools.executeTool(name, args);

        // Format result for MCP protocol
        return {
          content: [
            {
              type: 'text',
              text: typeof result === 'string' ? result : JSON.stringify(result, null, 2)
            }
          ]
        };

      } catch (error) {
        console.error(`❌ Tool execution error:`, error.message);
        return {
          content: [
            {
              type: 'text',
              text: `❌ Error: ${error.message}`
            }
          ],
          isError: true
        };
      }
    });
  }

  /**
   * Handle NetSuite authentication
   */
  async handleAuthentication(args = {}) {
    // Use environment variables if available, fallback to arguments
    const accountId = args.accountId || process.env.NETSUITE_ACCOUNT_ID;
    const clientId = args.clientId || process.env.NETSUITE_CLIENT_ID;

    // Validate that we have both values
    if (!accountId || !clientId) {
      return {
        content: [
          {
            type: 'text',
            text: '❌ Missing required credentials.\n\n' +
                  'Please provide credentials in one of two ways:\n\n' +
                  '1. Via arguments:\n' +
                  '   {\n' +
                  '     "accountId": "your-account-id",\n' +
                  '     "clientId": "your-client-id"\n' +
                  '   }\n\n' +
                  '2. Via environment variables (set in ~/.claude.json):\n' +
                  '   NETSUITE_ACCOUNT_ID\n' +
                  '   NETSUITE_CLIENT_ID'
          }
        ],
        isError: true
      };
    }

    // accountId goes into a hostname and a shell command (browser launcher)
    if (!/^[A-Za-z0-9_-]+$/.test(accountId)) {
      return {
        content: [{ type: 'text', text: '❌ Invalid NetSuite Account ID: use letters, digits, "-" or "_" only.' }],
        isError: true
      };
    }

    try {
      console.error('\n🔐 Starting NetSuite authentication...');
      console.error(`📋 Account ID: ${accountId}`);
      console.error(`📋 Client ID: ${clientId?.substring(0, 8)}...`);

      // Indicate if using environment variables
      if (process.env.NETSUITE_ACCOUNT_ID || process.env.NETSUITE_CLIENT_ID) {
        console.error('✅ Using credentials from environment variables');
      }

      if (this.authPending) {
        return {
          content: [{
            type: 'text',
            text: '⏳ A NetSuite login is already in progress. Finish it in the browser, then retry your request. ' +
                  `If the login tab was closed, reopen it: ${this.oauthManager.lastAuthUrl}`
          }]
        };
      }

      // Don't hold the tool call open for the whole browser login: SSO + MFA can
      // outlast the client's request timeout. Wait briefly, then report "pending"
      // and let the callback server finish the login in the background.
      const flow = this.oauthManager.startAuthFlow({ accountId, clientId });
      this.authPending = flow
        .then(() => {
          this.isAuthenticated = true;
          this.mcpTools.clearCache();
          // Not awaited: the tool list is already served from cache, and waiting
          // on NetSuite here could push the authenticate reply past client timeouts.
          this.refreshTools()
            .catch(e => console.error('⚠️  Tool fetch after login failed:', e.message))
            .then(() => this.notifyToolsChanged());
        })
        .catch(e => console.error('❌ Authentication failed:', e.message))
        .finally(() => { this.authPending = null; });

      const done = flow.then(() => 'done');
      done.catch(() => {}); // a late failure is logged by authPending; don't crash on it
      const outcome = await Promise.race([
        done,
        new Promise(resolve => setTimeout(() => resolve('pending'), AUTH_WAIT_MS).unref())
      ]);

      if (outcome === 'pending') {
        return {
          content: [{
            type: 'text',
            text: '⏳ A NetSuite login page was opened in the browser. Finish logging in there, then retry your request. ' +
                  'The NetSuite tools are already available in this chat; no restart is needed. ' +
                  `If no browser opened, use this link: ${this.oauthManager.lastAuthUrl}`
          }]
        };
      }

      await this.authPending;

      return {
        content: [
          {
            type: 'text',
            text: '✅ Successfully authenticated with NetSuite!\n\n' +
                  'The NetSuite tools in this chat now work; no restart is needed. Try asking:\n' +
                  '- "List all saved searches"\n' +
                  '- "Run a SuiteQL query to get customer data"\n' +
                  '- "Show me available reports"'
          }
        ]
      };

    } catch (error) {
      console.error('❌ Authentication failed:', error.message);
      return {
        content: [
          {
            type: 'text',
            text: `❌ Authentication failed: ${error.message}\n\n` +
                  'Please check:\n' +
                  '1. Your NetSuite Account ID is correct\n' +
                  '2. Your OAuth Client ID is correct\n' +
                  '3. The integration record has PKCE enabled\n' +
                  `4. The redirect URI is set to: http://localhost:${this.oauthManager.callbackServer.port}/callback\n` +
                  `5. Port ${this.oauthManager.callbackServer.port} is not in use by another application`
          }
        ],
        isError: true
      };
    }
  }

  /**
   * Saved tool list: last successful fetch, else the shipped snapshot, else none
   */
  async cachedTools() {
    for (const file of [this.toolsFile, TOOLS_SNAPSHOT]) {
      try {
        const tools = JSON.parse(await readFile(file, 'utf-8'));
        if (Array.isArray(tools) && tools.length) return tools;
      } catch {
        // missing or unreadable: try the next source
      }
    }
    return [];
  }

  /**
   * Fetch the live tool list from NetSuite and save it for the next tools/list
   */
  refreshTools() {
    // One fetch at a time: overlapping tools/list calls would otherwise race on
    // token refresh and on writing session.json / tools.json.
    this.refreshing ??= (async () => {
      const tools = await this.mcpTools.fetchTools();
      if (tools.length) await writePrivateAtomic(this.toolsFile, JSON.stringify(tools, null, 2));
      return tools;
    })().finally(() => { this.refreshing = null; });
    return this.refreshing;
  }

  /**
   * Tell the client to re-run tools/list (auth state changed the tool set)
   */
  async notifyToolsChanged() {
    try {
      await this.server.notification({ method: 'notifications/tools/list_changed' });
    } catch (e) {
      console.error('⚠️  list_changed notification failed:', e.message);
    }
  }

  /**
   * Handle logout
   */
  async handleLogout() {
    try {
      await this.oauthManager.clearSession();
      this.mcpTools.clearCache();
      this.isAuthenticated = false;
      await this.notifyToolsChanged();

      console.error('✅ Logged out successfully');

      return {
        content: [
          {
            type: 'text',
            text: '✅ Successfully logged out from NetSuite.\n\n' +
                  'Use netsuite_authenticate to login again.'
          }
        ]
      };

    } catch (error) {
      console.error('❌ Logout error:', error.message);
      return {
        content: [
          {
            type: 'text',
            text: `❌ Logout failed: ${error.message}`
          }
        ],
        isError: true
      };
    }
  }

  /**
   * Start the MCP server
   */
  async start() {
    console.error('🚀 NetSuite MCP Server starting...');
    console.error('📦 Version: 1.0.0');
    console.error('🔌 Transport: stdio (MCP Client)');
    console.error(`🌐 Callback Port: ${this.oauthManager.callbackServer.port}`);
    console.error(`📁 Sessions Directory: ${this.oauthManager.storage.storagePath}`);

    // Check if already authenticated
    this.isAuthenticated = await this.oauthManager.hasValidSession();
    if (this.isAuthenticated) {
      console.error('✅ Already authenticated with NetSuite');
      const accountId = await this.oauthManager.getAccountId();
      console.error(`📋 Account ID: ${accountId}`);
    } else {
      console.error('⚠️  Not authenticated - authentication required');
    }

    // Connect stdio transport
    const transport = new StdioServerTransport();
    await this.server.connect(transport);

    // Set up handlers after connection
    this.setupHandlers();

    console.error('✅ NetSuite MCP Server ready!\n');
  }
}

// Start the server
async function main() {
  try {
    const server = new NetSuiteMCPServer();
    await server.start();
  } catch (error) {
    console.error('❌ Fatal error starting MCP server:', error);
    process.exit(1);
  }
}

// Handle uncaught errors
process.on('uncaughtException', (error) => {
  console.error('❌ Uncaught exception:', error);
  process.exit(1);
});

process.on('unhandledRejection', (error) => {
  console.error('❌ Unhandled rejection:', error);
  process.exit(1);
});

// Start the server
main();
