import type * as React from "react";

import { cn } from "~/lib/utils";

function Empty({ className, icon, title, children }: { className?: string; icon?: React.ReactNode; title: string; children?: React.ReactNode }) {
  return (
    <div className={cn("flex flex-col items-center justify-center gap-2 rounded-xl border border-dashed px-6 py-10 text-center", className)}>
      {icon ? <div className="flex size-9 items-center justify-center rounded-lg bg-accent text-muted-foreground [&_svg]:size-4.5">{icon}</div> : null}
      <div className="font-medium">{title}</div>
      {children ? <div className="max-w-md text-muted-foreground">{children}</div> : null}
    </div>
  );
}

export { Empty };
