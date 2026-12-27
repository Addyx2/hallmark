// What a connected root agent may do. The same list serves MCP and the API, so
// the two cannot drift apart. Nothing here can change the root agent's own
// guardrails, decide something that waits on the person, or reach another root.

const text = (description) => ({ type: 'string', description });
const agentId = text('Agent ID. Leave out to act as the root agent.');
const schema = (properties = {}, required = []) => ({ type: 'object', properties, ...(required.length ? { required } : {}), additionalProperties: false });

export function createTools(h) {
  const place = text('Place ID from list_places');
  return [
    {
      name: 'who_am_i', title: 'Your Imprint', rest: ['GET', '/me'],
      description: 'Your Imprint, your permissions, what is left to spend and the guardrails your responsible person set.',
      inputSchema: schema(), run: (root) => h.me(root),
    },
    {
      name: 'list_places', title: 'Places', rest: ['GET', '/places'],
      description: 'Places this service offers, and whether each one is open to roam or has a barricade.',
      inputSchema: schema(), run: () => ({ places: h.places() }),
    },
    {
      name: 'list_agents', title: 'Your agents', rest: ['GET', '/agents'],
      description: 'You and the sub-agents your Imprint covers, with their permissions and status.',
      inputSchema: schema(), run: (root) => ({ agents: h.agents(root) }),
    },
    {
      name: 'add_sub_agent', title: 'Add a sub-agent', rest: ['POST', '/agents'],
      description: 'Add a sub-agent. It inherits your Imprint and can only hold permissions its parent holds.',
      inputSchema: schema({ name: text('Name, up to 60 characters'), permissions: { type: 'array', items: { type: 'string' }, description: 'Place IDs' }, parent: agentId, limit: { type: 'integer', description: 'Most it may spend, in pence' } }, ['name', 'permissions']),
      run: (root, a) => h.addAgent(root, a),
    },
    {
      name: 'remove_sub_agent', title: 'Remove a sub-agent', rest: ['POST', '/agents/:agent/remove'],
      description: 'Remove a sub-agent and everything below it. This cannot be undone.',
      inputSchema: schema({ agent: text('Agent ID') }, ['agent']), annotations: { destructiveHint: true },
      run: (root, a) => h.removeAgent(root, a.agent),
    },
    {
      name: 'request', title: 'Make a request', rest: ['POST', '/requests'],
      description: 'Send yourself or a sub-agent to a place. A sub-agent’s request waits for you, and some requests wait for your responsible person.',
      inputSchema: schema({ place, agent: agentId, amount: { type: 'integer', description: 'Amount in pence, for places that spend' } }, ['place']),
      run: (root, a) => h.request(root, a),
    },
    {
      name: 'check_request', title: 'Check a request', rest: ['GET', '/requests/:request'],
      description: 'What happened to a request, or who it is waiting for.',
      inputSchema: schema({ request: text('Request ID') }, ['request']), run: (root, a) => h.checkRequest(root, a.request),
    },
    {
      name: 'decide_request', title: 'Decide a sub-agent’s request', rest: ['POST', '/requests/:request/decision'],
      description: 'Approve or decline a request from one of your sub-agents. You cannot decide a request that waits for your responsible person.',
      inputSchema: schema({ request: text('Request ID'), approve: { type: 'boolean' } }, ['request', 'approve']), run: (root, a) => h.decide(root, a),
    },
    {
      name: 'trackline', title: 'Trackline', rest: ['GET', '/trackline'],
      description: 'Everywhere you and your sub-agents have been, newest first.',
      inputSchema: schema({ agent: agentId }), run: (root, a) => ({ stops: h.trackline(root, a.agent) }),
    },
    {
      name: 'seal_file', title: 'Seal a file', rest: ['POST', '/seals'],
      description: 'Leave a seal on a file you or a sub-agent made. Returns the sealed file, or a separate seal for formats that cannot carry one. The seal contains your responsible person’s ID.',
      inputSchema: schema({ name: text('File name'), file: text('File contents, base64'), agent: agentId }, ['name', 'file']), run: (root, a) => h.seal(root, a),
    },
  ];
}
