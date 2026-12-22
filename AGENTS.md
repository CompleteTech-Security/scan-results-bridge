# Repository instructions

Read README.md, CONTRIBUTING.md, SECURITY.md and LICENSING.md before changes.
This is optional offline report conversion for node2shell-check issue #14.
Keep the entry point standalone and stdlib-only. No uploads, network requests,
credentials or target execution. Preserve uncertainty and not_tested; do not
fabricate source locations. Keep bounds, privacy projection, stable fingerprints,
input protection and atomic output. Test synthetic reports only.
Run python -m unittest -v, CLI help and git diff --check. Require GitHub Copilot
review and exact-head hosted CI before merge. Never terminate or shut down WSL.

## Cloudflare Agents SDK

Use the project-local skill for agent development and the shared read-only
GitHub Code Mode runner for repository inspection. Keep this repository's
Python entry point standalone and offline.

When adapting the pinned SDK examples, apply these compatibility rules for
the installed packages.

- Await `routeAgentRequest()` before using a fallback response. Await
  `getAgentByName()` before invoking a method or forwarding a request.
- Use a route prefix such as `api/agents`. If you set the client's
  `basePath`, include the Agent binding and instance in the complete path.
- Extend `AIChatAgent` from `@cloudflare/ai-chat` for examples that use
  `onChatMessage()` or stored chat messages.
- Persist checkpoints with `ctx.stash(data)`. Read `ctx.snapshot` in
  `onFiberRecovered()` and check whether a snapshot exists.
- Read the map returned by `getCallableMethods()` inside the Agent. Expose
  any operation needed by the client through an authorized `@callable` method.
- Pass keys such as `state` to the observability subscription helper. The
  helper supplies the diagnostics channel prefix.
- Use `inputSchema` for tool definitions with AI SDK 5 and later.
- Read the raw webhook body once and use the same data for signature
  verification and parsing.
- Pass the parsed header array from PostalMime to `isAutoReplyEmail()`.
  `AgentEmail.headers` is a Fetch `Headers` object.
  [Cloudflare email example](https://developers.cloudflare.com/agents/examples/email-agent/#detecting-auto-reply-emails)
- Manage the chat input locally and submit the user message with
  `useAgentChat().sendMessage()` from `@cloudflare/ai-chat/react`.
  [Cloudflare chat client example](https://github.com/cloudflare/agents/blob/93a9d6f5b982faf48ba378f4019ed18a43735134/packages/ai-chat/README.md#client)
- For voice development with current SDK packages, import the voice mixin
  and built-in providers from `agents/voice`. Initialize Workers AI
  providers with `this.env.AI`. For conversational `withVoice`, use
  `WorkersAIFluxSTT` and `WorkersAITTS`. Return the reply string or stream
  from `onTurn()` and pass `context.signal` to the model call.
  [Cloudflare voice guide](https://developers.cloudflare.com/agents/agent-class/communication-channels/voice/)
- In React voice clients, import `useVoiceAgent` from `agents/voice/react`.
  Use the hook's `status` to render call state and `startCall()` and
  `endCall()` for call controls.
- For inference during local development of a Worker that uses Workers AI,
  configure its `AI` binding as a remote binding in Wrangler and use an
  authorized Cloudflare account. Use a mock for offline tests.
  [Cloudflare local development](https://developers.cloudflare.com/workers/local-development/#recommended-remote-bindings)
- In a Vite configuration, import the decorator plugin as a default import
  with `import agents from "agents/vite"`. Put `agents()` before the React
  and Cloudflare plugins in the plugin list.
  [Cloudflare Vite configuration](https://github.com/cloudflare/agents/blob/main/docs/agents/configuration.md#vite-configuration)
- Await `this.subAgent(Child, name)` before calling the child. For Think's
  `chat()`, supply a `StreamCallback` with `onStart`, `onEvent`,
  `onDone`, and `onError` handlers.
  [Cloudflare Think callbacks](https://github.com/cloudflare/agents/blob/main/docs/think/sub-agents.md#streamcallback)
- When using legacy `createBrowserTools()` from `agents/browser/ai`,
  pass the durable Agent's `ctx` and export `CodemodeRuntime` from
  `agents/browser` in the Worker entry point. The Code Mode Vite plugin
  can supply that export. For new integrations follow the current Browser
  guide.
  [Cloudflare browser configuration](https://developers.cloudflare.com/agents/tools/browser/#legacy-browser-tools)
