import { Eraser, FileText, KeyRound, Search, ShieldAlert } from "lucide-react";
import type * as React from "react";

import { cn } from "~/lib/utils";

export type ViewId = "find" | "clean" | "rotate" | "report";

const ITEMS: Array<{ id: ViewId; label: string; icon: React.ReactNode }> = [
  { id: "find", label: "Find", icon: <Search /> },
  { id: "clean", label: "Clean", icon: <Eraser /> },
  { id: "rotate", label: "Rotate keys", icon: <KeyRound /> },
  { id: "report", label: "Report", icon: <FileText /> },
];

interface SidebarProps {
  view: ViewId;
  onView: (view: ViewId) => void;
  counts: Partial<Record<ViewId, number>>;
  footer: React.ReactNode;
  macInset: boolean;
}

export function Sidebar({ view, onView, counts, footer, macInset }: SidebarProps) {
  return (
    <aside className="flex w-56 shrink-0 flex-col border-r bg-sidebar">
      {/* Room for the macOS window buttons; the strip also moves the window. */}
      <div className={cn("drag-region flex items-end px-4 pb-3", macInset ? "h-[76px]" : "h-14")}>
        <div className="flex items-center gap-2">
          <div className="flex size-6 items-center justify-center rounded-md bg-primary text-primary-foreground">
            <ShieldAlert className="size-3.5" />
          </div>
          <span className="font-semibold tracking-tight">Worm Fixer</span>
        </div>
      </div>
      <nav className="flex flex-col gap-0.5 px-2">
        {ITEMS.map((item) => (
          <button
            aria-current={view === item.id ? "page" : undefined}
            className={cn(
              "flex h-8 cursor-pointer items-center gap-2 rounded-lg px-2.5 text-left text-sm outline-none transition-colors focus-visible:ring-2 focus-visible:ring-ring [&_svg]:size-4 [&_svg]:text-muted-foreground",
              view === item.id
                ? "bg-sidebar-row-active font-medium shadow-xs ring-1 ring-border [&_svg]:text-foreground"
                : "text-secondary-foreground hover:bg-sidebar-row-hover",
            )}
            data-nav={item.id}
            key={item.id}
            onClick={() => onView(item.id)}
            type="button"
          >
            {item.icon}
            <span className="flex-1">{item.label}</span>
            {counts[item.id] ? (
              <span className="rounded-sm bg-accent px-1.5 text-muted-foreground text-xs tabular-nums">{counts[item.id]}</span>
            ) : null}
          </button>
        ))}
      </nav>
      <div className="mt-auto px-4 py-3 text-muted-foreground text-xs">{footer}</div>
    </aside>
  );
}
