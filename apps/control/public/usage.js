// Sums over the hourly visit counts a vendor keeps. No page code here, so tests can run it.

export const PARTS = ['00', '03', '06', '09', '12', '15', '18', '21'];
const add = (rows, key) => rows.reduce((n, r) => n + r[key], 0);
const agent = (r) => !!r.user;

/** `rows` cover the chosen days, barricades included. Hours are read in the viewer's own time zone. */
export function usageOf(rows, places) {
  const roamed = rows.filter((r) => r.observed);
  const agents = new Set(roamed.filter(agent).map((r) => r.who));
  const users = new Map();
  for (const r of roamed.filter(agent)) {
    const u = users.get(r.user) ?? { id: r.user, visits: 0, agents: new Set(), places: new Map(), last: 0 };
    u.visits += r.observed;
    u.agents.add(r.who);
    u.places.set(r.place, (u.places.get(r.place) ?? 0) + r.observed);
    u.last = Math.max(u.last, r.at);
    users.set(r.user, u);
  }
  const grid = places.map((p) => {
    const here = roamed.filter((r) => r.place === p.id);
    const parts = PARTS.map(() => 0);
    for (const r of here) parts[Math.floor(new Date(r.at * 1000).getHours() / 3)] += r.observed;
    return { place: p, parts, visits: add(here, 'observed'), agents: new Set(here.filter(agent).map((r) => r.who)).size };
  });
  return {
    visits: add(roamed, 'observed'), identified: add(roamed, 'identified'), agents: agents.size, grid,
    // Roamed, and also asked for something behind a barricade.
    further: new Set(rows.filter((r) => agents.has(r.who) && r.admitted + r.refused).map((r) => r.who)).size,
    users: [...users.values()].map((u) => ({ ...u, agents: u.agents.size, favourite: [...u.places].sort((a, b) => b[1] - a[1])[0][0] })).sort((a, b) => b.visits - a.visits),
  };
}
/** How strong a cell is drawn, from 0 for none to 4 for the busiest. */
export const heat = (n, top) => (n ? Math.ceil((n / top) * 4) : 0);
