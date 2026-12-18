export default {
  roots: ['<rootDir>'],
  testEnvironment: 'node',
  extensionsToTreatAsEsm: ['.ts'],
  transform: {
    '^.+\\.tsx?$': ['ts-jest', { tsconfig: '<rootDir>/test/tsconfig.json', useESM: true, diagnostics: false }],
    // jwks-rsa (CommonJS) requires `jose`, which is ESM-only, and Jest cannot require() ESM before Node 24.9.
    // Transpile `jose` to CommonJS. https://github.com/auth0/node-jwks-rsa/issues/493
    '^.+/node_modules/jose/.+\\.js$': [
      'ts-jest',
      { tsconfig: '<rootDir>/test/tsconfig.jose.json', useESM: false, diagnostics: false }
    ]
  },
  transformIgnorePatterns: ['/node_modules/(?!jose/)'],
  restoreMocks: true,
  clearMocks: true,
  testMatch: ['**/test/spec/**/*.ts'],
  reporters: ['default', 'jest-junit'],
  modulePathIgnorePatterns: ['<rootDir>/dist/'],
  moduleNameMapper: {
    '^src/(.*)$': '<rootDir>/src/$1',
    // ts rewrites relative \'.ts\' imports to \'.js\'; resolve them back to the source
    '^(\\.{1,2}/.*)\\.js$': '$1'
  }
};
