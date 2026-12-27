// Disjoint budget slices (spec §9.2). A child's slice leaves its parent's balance.

import { HallmarkError } from '@pascaal/hallmark';

export const SPENDABLE = Object.freeze(['req', 'tin', 'tout', 'cost']);

export class BudgetStore {
  constructor() { this.accounts = new Map(); }

  open(id, budget, exp) {
    if (!this.accounts.has(id)) this.accounts.set(id, { budget: { ...budget }, exp, used: {}, children: new Map() });
  }

  remaining(id) {
    const a = this.accounts.get(id);
    if (!a) return undefined;
    return Object.fromEntries(SPENDABLE.map((f) => {
      let left = a.budget[f] - (a.used[f] ?? 0);
      for (const child of a.children.values()) left -= child.budget[f];
      return [f, Math.max(0, left)];
    }));
  }

  /** Move a slice from parent to child, or refuse without changing anything. */
  allocate(parentId, childId, budget, exp, now, { countWidth = true } = {}) {
    const parent = this.accounts.get(parentId);
    const refuse = (d) => HallmarkError.fail('HLM_5003', 'budget_overlap', d);
    if (!parent || parent.children.has(childId) || this.accounts.has(childId)) refuse('no parent balance, or slice already issued');
    const left = this.remaining(parentId);
    for (const f of SPENDABLE) if (budget[f] > left[f]) refuse(`${f}: requested ${budget[f]}, ${left[f]} unallocated`);
    if (countWidth && parent.children.size >= parent.budget.wid) refuse(`parent may have at most ${parent.budget.wid} children`);
    let conc = budget.conc;
    for (const c of parent.children.values()) if (c.exp > now) conc += c.budget.conc;
    if (conc > parent.budget.conc) refuse('concurrency is already allocated');
    parent.children.set(childId, { budget: { ...budget }, exp });
    this.open(childId, budget, exp);
  }

  /** Close an expired slice: the parent keeps only what was spent and gets the rest back. */
  close(parentId, id) {
    const a = this.accounts.get(id);
    const slice = this.accounts.get(parentId)?.children.get(id);
    if (a && slice) {
      for (const f of SPENDABLE) {
        let spent = a.used[f] ?? 0;
        for (const c of a.children.values()) spent += c.budget[f];
        slice.budget[f] = spent;
      }
    }
    this.accounts.delete(id);
  }

  /** Charge observed usage. Returns the fields that went over the slice. */
  charge(id, usage) {
    const a = this.accounts.get(id);
    if (!a) return [];
    const left = this.remaining(id);
    const over = [];
    for (const f of SPENDABLE) {
      const n = usage[f] ?? 0;
      if (!Number.isSafeInteger(n) || n < 0) HallmarkError.fail('HLM_1005', 'malformed', `usage.${f} must be a non-negative integer`);
      if (n > left[f]) over.push(f);
    }
    for (const f of SPENDABLE) a.used[f] = (a.used[f] ?? 0) + (usage[f] ?? 0);
    return over;
  }
}
