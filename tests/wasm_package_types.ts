import init, { initSync } from '../pkg/nazgul.js';
import * as raw from '../pkg/nazgul_bg.wasm';

declare const module: WebAssembly.Module;
const output = await init({ module_or_path: module });
const tables: WebAssembly.Table[] = [
    output.__wbindgen_export_2,
    initSync({ module }).__wbindgen_export_2,
    raw.__wbindgen_export_2,
];
void tables;
