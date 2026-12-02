import { defineConfig } from 'vitest/config';

// Offline unit tests only. Live quality evaluation runs via `npm run eval`.
export default defineConfig({
  test: {
    globals: true,
    environment: 'node',
    include: ['src/__tests__/**/*.test.ts'],
    testTimeout: 15_000,
    hookTimeout: 15_000,
  },
});
