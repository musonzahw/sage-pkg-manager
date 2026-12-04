import React from 'react';
import { Moon, Sun } from 'lucide-react';
import type { ThemeMode } from '../lib/theme';

interface ThemeToggleButtonProps {
  theme: ThemeMode;
  onToggle: (event: React.MouseEvent<HTMLButtonElement>) => void;
  showLabel?: boolean;
}

export function ThemeToggleButton({
  theme,
  onToggle,
  showLabel = false,
}: ThemeToggleButtonProps) {
  const isDark = theme === 'dark';

  return (
    <button
      type="button"
      onClick={onToggle}
      aria-label={isDark ? 'Switch to light mode' : 'Switch to dark mode'}
      title={isDark ? 'Switch to light mode' : 'Switch to dark mode'}
      className="inline-flex items-center justify-center gap-2 rounded-full border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#2244F6]"
    >
      {isDark ? (
        <Sun className="h-3.5 w-3.5 text-amber-400 shrink-0" />
      ) : (
        <Moon className="h-3.5 w-3.5 text-slate-700 shrink-0" />
      )}
      {showLabel && <span>{isDark ? 'Light' : 'Dark'}</span>}
    </button>
  );
}
