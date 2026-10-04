import type { Language } from './types';

const BY_EXTENSION: Record<string, Language> = {
  '.js': 'js',
  '.cjs': 'js',
  '.mjs': 'js',
  '.jsx': 'jsx',
  '.ts': 'ts',
  '.mts': 'ts',
  '.cts': 'ts',
  '.tsx': 'tsx',
  '.cs': 'cs',
  '.cshtml': 'cshtml',
  '.html': 'html',
  '.htm': 'html',
  '.config': 'config',
};

export function languageOf(filePath: string): Language {
  const m = /\.[^./\\]+$/.exec(filePath.toLowerCase());
  return (m && BY_EXTENSION[m[0]]) || 'other';
}

export function isScriptLanguage(language: Language): language is 'js' | 'jsx' | 'ts' | 'tsx' {
  return language === 'js' || language === 'jsx' || language === 'ts' || language === 'tsx';
}

export function isTypeScript(language: Language): boolean {
  return language === 'ts' || language === 'tsx';
}
