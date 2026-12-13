"use client";

import { useEffect, useSyncExternalStore } from "react";

// Page-contributed Cmd+K commands (e.g. "jump to failing check" on a scan).

export interface PaletteCommand {
  id: string;
  group: string;
  label: string;
  hint?: string;
  keywords?: string[];
  run: () => void;
}

type Listener = () => void;

const sources = new Map<string, PaletteCommand[]>();
const listeners = new Set<Listener>();
let snapshot: PaletteCommand[] = [];

function emit() {
  snapshot = [...sources.values()].flat();
  for (const l of listeners) l();
}

export function usePageCommands(sourceId: string, commands: PaletteCommand[]) {
  useEffect(() => {
    sources.set(sourceId, commands);
    emit();
    return () => {
      sources.delete(sourceId);
      emit();
    };
  }, [sourceId, commands]);
}

export function usePaletteCommands(): PaletteCommand[] {
  return useSyncExternalStore(
    (l) => {
      listeners.add(l);
      return () => listeners.delete(l);
    },
    () => snapshot,
    () => EMPTY,
  );
}

const EMPTY: PaletteCommand[] = [];

export const OPEN_PALETTE_EVENT = "sg:open-palette";
export const FOCUS_SCAN_EVENT = "sg:focus-scan";

export function openPalette() {
  window.dispatchEvent(new Event(OPEN_PALETTE_EVENT));
}
