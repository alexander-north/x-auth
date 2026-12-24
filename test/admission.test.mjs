import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import {
  admit,
  grantAccess,
  inviteAccess,
  listPendingRequests,
  revokeAccess,
  revokeInvite,
  setAccessModel,
} from '../src/admission.ts';

const schema = ['0001_identity', '0002_admission']
  .map((name) => readFileSync(new URL(`../migrations/${name}.sql`, import.meta.url), 'utf8')).join('\n');
const alice = { id: 'alice-123', email: 'alice@example.com', emailVerified: true };
const bob = { id: 'bob-456', email: 'bob@example.com', emailVerified: true };

function openDatabase(t) {
  const sqlite = new DatabaseSync(':memory:');
  t.after(() => sqlite.close());
  sqlite.exec(schema);

  return {
    prepare(sql) {
      const statement = sqlite.prepare(sql);
      return {
        bind(...values) {
          const parameters = Object.fromEntries(values.map((value, index) => [`?${index + 1}`, value]));
          return {
            first: async (column) => {
              const row = statement.get(parameters);
              return column === undefined ? row ?? null : row?.[column] ?? null;
            },
            all: async () => ({ results: statement.all(parameters) }),
            run: async () => statement.run(parameters),
          };
        },
      };
    },
    async batch(statements) {
      sqlite.exec('BEGIN');
      try {
        const results = [];
        for (const statement of statements) results.push(await statement.run());
        sqlite.exec('COMMIT');
        return results;
      } catch (error) {
        sqlite.exec('ROLLBACK');
        throw error;
      }
    },
  };
}

test('default denial, public admission, and private subject grants are per client', async (t) => {
  const db = openDatabase(t);
  assert.equal(await admit(db, 'app', alice), false);
  await setAccessModel(db, 'app', 'public');
  assert.equal(await admit(db, 'app', { ...alice, emailVerified: false }), true);
  assert.equal(await admit(db, 'app', { ...alice, id: '' }), false);

  await setAccessModel(db, 'app', 'private');
  await setAccessModel(db, 'different-app', 'private');
  await grantAccess(db, 'app', alice.id);
  assert.equal(await admit(db, 'app', { ...alice, email: 'changed@example.com' }), true);
  assert.equal(await admit(db, 'app', { ...bob, email: alice.email }), false);
  assert.equal(await admit(db, 'different-app', alice), false);
  await revokeAccess(db, 'app', alice.id);
  assert.equal(await admit(db, 'app', alice), false);
});

test('an invite matches a verified email once and follows its claimed subject', async (t) => {
  const db = openDatabase(t);
  await setAccessModel(db, 'app', 'invite');
  await inviteAccess(db, 'app', ' Alice@Example.com ');
  assert.equal(await admit(db, 'app', { ...bob, email: alice.email, emailVerified: false }), false);
  assert.equal(await admit(db, 'app', bob), false);
  assert.equal(await admit(db, 'app', alice), true);
  assert.equal(await admit(db, 'app', { ...bob, email: alice.email }), false);
  assert.equal(await admit(db, 'app', { ...alice, email: bob.email, emailVerified: false }), true);

  await revokeAccess(db, 'app', alice.id);
  assert.equal(await admit(db, 'app', alice), false);
  assert.equal(await admit(db, 'app', { ...bob, email: alice.email }), false);
  await inviteAccess(db, 'app', alice.email);
  assert.equal(await admit(db, 'app', { ...bob, email: alice.email }), false);
  assert.equal(await admit(db, 'app', alice), true);

  await inviteAccess(db, 'app', bob.email);
  await revokeInvite(db, 'app', bob.email);
  assert.equal(await admit(db, 'app', bob), false);
});

test('concurrent attempts to claim an invitation admit exactly one subject', async (t) => {
  const db = openDatabase(t);
  await setAccessModel(db, 'app', 'invite');
  await inviteAccess(db, 'app', alice.email);
  const sameEmailBob = { ...bob, email: alice.email };
  const results = await Promise.all([admit(db, 'app', alice), admit(db, 'app', sameEmailBob)]);
  assert.equal(results.filter(Boolean).length, 1);
  assert.equal(await admit(db, 'app', alice), results[0]);
  assert.equal(await admit(db, 'app', sameEmailBob), results[1]);
});

test('requests are deduplicated by subject and approval stays scoped to one app', async (t) => {
  const db = openDatabase(t);
  await setAccessModel(db, 'app', 'request');
  await setAccessModel(db, 'different-app', 'request');

  assert.equal(await admit(db, 'app', alice), false);
  assert.equal(await admit(db, 'app', alice), false);
  const pending = await listPendingRequests(db, 'app');
  assert.equal(pending.length, 1);
  assert.deepEqual(pending[0], {
    subject: alice.id,
    email: alice.email,
    emailVerified: true,
    requestedAt: pending[0].requestedAt,
  });
  assert.match(pending[0].requestedAt, /^\d{4}-\d{2}-\d{2} /);
  assert.deepEqual(await listPendingRequests(db, 'different-app'), []);

  await grantAccess(db, 'app', alice.id);
  assert.deepEqual(await listPendingRequests(db, 'app'), []);
  assert.equal(await admit(db, 'app', alice), true);
  assert.equal(await admit(db, 'different-app', alice), false);
  await revokeAccess(db, 'app', alice.id);
  assert.equal(await admit(db, 'app', alice), false);
  assert.equal((await listPendingRequests(db, 'app')).length, 1);
});
