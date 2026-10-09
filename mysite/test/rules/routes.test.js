// Rules tests for the public `routes` collection (School-Map shared routes).
// Run: cd mysite/test/rules && npm install && npm test   (needs firebase-tools + Java)
import test, { before, after, beforeEach } from 'node:test';
import fs from 'node:fs';
import { initializeTestEnvironment, assertFails, assertSucceeds } from '@firebase/rules-unit-testing';
import { doc, getDoc, getDocs, addDoc, setDoc, collection, serverTimestamp, Timestamp } from 'firebase/firestore';

let env;
before(async () => {
  env = await initializeTestEnvironment({
    projectId: 'demo-bookware',
    firestore: { rules: fs.readFileSync(process.env.RULES_FILE || new URL('../../firestore.rules', import.meta.url), 'utf8'), host: '127.0.0.1', port: 8183 },
  });
});
after(() => env.cleanup());
beforeEach(() => env.clearFirestore());

const anon = () => env.unauthenticatedContext().firestore();
const route = (stops, extra = {}) => ({ stops, name: '', created: serverTimestamp(), ...extra });

test('the app\'s own writes still work without sign-in', async () => {
  await assertSucceeds(addDoc(collection(anon(), 'routes'), route(['A115', 'B101'])));
  await assertSucceeds(addDoc(collection(anon(), 'routes'), route(['A115', 'Front_Stair', 'C-101'], { name: 'Chem to lunch' })));
});

test('XSS payloads, junk and oversized routes are refused', async () => {
  const col = collection(anon(), 'routes');
  await assertFails(addDoc(col, route(['<img src=x onerror=alert(1)>', 'A115'])));
  await assertFails(addDoc(col, route(['A115', 'B101', 'C101', 'D101', 'E101', 'F101', 'A116', 'B102', 'C102', 'D102', 'E102'])));
  await assertFails(addDoc(col, route(['A115'])));
  await assertFails(addDoc(col, route(['A115', 'x'.repeat(25)])));
  await assertFails(addDoc(col, route(['A115', 'B101'], { name: 'n'.repeat(41) })));
  await assertFails(addDoc(col, route(['A115', 'B101'], { extra: 'field' })));
  await assertFails(addDoc(col, { stops: ['A115', 'B101'], name: '', created: Timestamp.fromMillis(0) }));
});

test('routes can be fetched by ID but not listed', async () => {
  await env.withSecurityRulesDisabled((c) => setDoc(doc(c.firestore(), 'routes/r1'), { stops: ['A115', 'B101'], name: '' }));
  await assertSucceeds(getDoc(doc(anon(), 'routes/r1')));
  await assertFails(getDocs(collection(anon(), 'routes')));
});
