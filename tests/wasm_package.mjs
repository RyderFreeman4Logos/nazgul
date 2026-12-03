import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import init, { hello, initSync, WasmKeyPair } from '../pkg/nazgul.js';

const bytes = await readFile(new URL('../pkg/nazgul_bg.wasm', import.meta.url));
const module = new WebAssembly.Module(bytes);
const casts = WebAssembly.Module.imports(module)
    .filter(({ name }) => name.startsWith('__wbindgen_cast_'))
    .map(({ name }) => name);
assert.deepEqual(casts, casts.toSorted());
assert(WebAssembly.Module.exports(module).some(
    ({ name, kind }) => name === '__wbindgen_export_2' && kind === 'table'
));
// Both entry points attach the compiled module to the default initializer.
function checkModule(initializer, compiled) {
    assert.deepEqual(Object.getOwnPropertyDescriptor(initializer, '__wbindgen_wasm_module'), {
        value: compiled, enumerable: true, configurable: true, writable: true,
    });
}
const alternate = new WebAssembly.Module(bytes);
assert.equal(Object.hasOwn(init, '__wbindgen_wasm_module'), false);
const output = await init({ module_or_path: module });
assert(output.__wbindgen_export_2 instanceof WebAssembly.Table);
checkModule(init, module);
assert.equal(initSync({ module: alternate }), output);
checkModule(init, module);

const sync = await import('../pkg/nazgul.js?sync');
assert.equal(Object.hasOwn(sync.default, '__wbindgen_wasm_module'), false);
const syncOutput = sync.initSync({ module: alternate });
assert(syncOutput.__wbindgen_export_2 instanceof WebAssembly.Table);
checkModule(sync.default, alternate);
assert.equal(await sync.default({ module_or_path: module }), syncOutput);
checkModule(sync.default, alternate);
assert.equal(hello(), 'Hello from Nazgul!');

// RFC 9496, Appendix A.1: the canonical generator is the public key of scalar 1.
const one = new Uint8Array(32);
one[0] = 1;
const fixed = WasmKeyPair.fromSecretBytes(one);
const encoded = WasmKeyPair.fromSecretBase58(fixed.toSecretBase58());
const generated = WasmKeyPair.generate();
const restored = WasmKeyPair.fromSecretBytes(generated.toSecretBytes());
assert.equal(Buffer.from(fixed.getPublicBytes()).toString('hex'),
    'e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76');
assert.deepEqual(fixed.toSecretBytes(), one);
assert.equal(encoded.getPublicBase58(), fixed.getPublicBase58());
assert.equal(generated.getPublicBytes().length, 32);
assert.equal(restored.getPublicBase58(), generated.getPublicBase58());
assert.throws(() => WasmKeyPair.fromSecretBytes(new Uint8Array(31)));
for (const key of [restored, generated, encoded, fixed]) key.free();
