import cleanup from 'rollup-plugin-cleanup';
import typescript from '@rollup/plugin-typescript';
import { readFileSync } from 'node:fs';

const banner = readFileSync(new URL('./build-scripts/license-template.txt', import.meta.url), 'utf8').trim();

const tsPlugin = (outDir) => typescript({
  tsconfig: './tsconfig.json',
  compilerOptions: {
    sourceMap: true,
    declaration: false,
    emitDeclarationOnly: false,
    outDir,
  }
});

export default [
  // ESM only: dependencies stay external
  {
    input: 'src/index.ts',
    external: ['@okta/auth-foundation', 'jwks-rsa'],
    output: {
      dir: 'dist/esm',
      format: 'es',
      sourcemap: true,
      preserveModules: true,
      preserveModulesRoot: 'src',
      banner,
    },
    plugins: [tsPlugin('dist/esm'), cleanup({ extensions: ['js', 'ts'], comments: 'none' })]
  }
];
