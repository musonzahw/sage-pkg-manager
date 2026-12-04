import type React from 'react';
import { flushSync } from 'react-dom';

export type ThemeMode = 'light' | 'dark';

const THEME_STORAGE_KEY = 'sage.theme';

export function getInitialTheme(): ThemeMode {
  if (typeof window === 'undefined') return 'light';
  try {
    const saved = window.localStorage.getItem(THEME_STORAGE_KEY);
    if (saved === 'dark' || saved === 'light') {
      return saved;
    }
  } catch {
    // Ignore storage read errors
  }
  return 'light';
}

export function applyThemeToDocument(theme: ThemeMode): void {
  if (typeof document === 'undefined') return;
  const root = document.documentElement;
  root.classList.toggle('dark', theme === 'dark');
  root.style.colorScheme = theme;
  try {
    window.localStorage.setItem(THEME_STORAGE_KEY, theme);
  } catch {
    // Ignore storage write errors
  }
}

type DocumentWithTransition = Document & {
  startViewTransition?: (callback: () => void) => {
    ready: Promise<void>;
    finished: Promise<void>;
  };
};

export function toggleThemeWithCircularReveal(
  currentTheme: ThemeMode,
  setTheme: (next: ThemeMode) => void,
  event?: React.MouseEvent<HTMLElement>,
): void {
  const nextTheme: ThemeMode = currentTheme === 'light' ? 'dark' : 'light';
  const doc = document as DocumentWithTransition;
  const prefersReducedMotion =
    typeof window !== 'undefined' &&
    window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  if (!doc.startViewTransition || prefersReducedMotion) {
    applyThemeToDocument(nextTheme);
    setTheme(nextTheme);
    return;
  }

  let x = window.innerWidth / 2;
  let y = 28;

  if (event) {
    if (event.clientX > 0 || event.clientY > 0) {
      x = event.clientX;
      y = event.clientY;
    } else if (event.currentTarget) {
      const rect = event.currentTarget.getBoundingClientRect();
      x = rect.left + rect.width / 2;
      y = rect.top + rect.height / 2;
    }
  }

  const endRadius = Math.hypot(
    Math.max(x, window.innerWidth - x),
    Math.max(y, window.innerHeight - y),
  );

  const transition = doc.startViewTransition(() => {
    flushSync(() => {
      applyThemeToDocument(nextTheme);
      setTheme(nextTheme);
    });
  });

  transition.ready
    .then(() => {
      document.documentElement.animate(
        {
          clipPath: [
            `circle(0px at ${x}px ${y}px)`,
            `circle(${endRadius}px at ${x}px ${y}px)`,
          ],
        },
        {
          duration: 540,
          easing: 'cubic-bezier(0.22, 1, 0.36, 1)',
          pseudoElement: '::view-transition-new(root)',
        },
      );
    })
    .catch(() => {
      // Fallback already applied synchronously inside callback
    });
}
