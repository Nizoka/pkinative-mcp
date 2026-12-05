import eslint from '@eslint/js';
import tseslint from 'typescript-eslint';

export default tseslint.config(
    eslint.configs.recommended,
    ...tseslint.configs.strict,
    {
        languageOptions: {
            parserOptions: {
                projectService: true,
                tsconfigRootDir: import.meta.dirname,
            },
        },
        rules: {
            '@typescript-eslint/no-unused-vars': ['error', { argsIgnorePattern: '^_' }],
            '@typescript-eslint/no-explicit-any': 'error',
            '@typescript-eslint/no-non-null-assertion': 'warn',
            '@typescript-eslint/consistent-type-imports': ['error', { prefer: 'type-imports', fixStyle: 'inline-type-imports' }],
            'eqeqeq': ['error', 'always'],
            'no-throw-literal': 'error',
            'no-shadow': 'off',
            '@typescript-eslint/no-shadow': 'error',
            'no-var': 'error',
            'prefer-const': 'error',
            'no-eval': 'error',
            'no-implied-eval': 'error',
            'no-new-func': 'error',
            // On stdio, stdout IS the JSON-RPC channel: a stray console.log corrupts every host.
            'no-console': ['error', { allow: ['warn', 'error'] }],
            // Clean Code ratchet (audit round 4): each ceiling is the worst value in src/ today, so nothing
            // new gets worse than what exists. Lower a ceiling when the function holding it is split;
            // the target is complexity 10 and 50 lines (ROADMAP "Next": Clean Code tier B).
            'max-depth': ['error', 4],
            'max-params': ['error', 5],
            'complexity': ['error', 27],
            'max-lines-per-function': ['error', { max: 119, skipBlankLines: true, skipComments: true }],
        },
    },
    {
        ignores: ['dist/**', 'coverage/**', '*.config.*', 'tests/**'],
    },
);
