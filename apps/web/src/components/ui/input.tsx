import type * as React from "react";

import { cn } from "~/lib/utils";

function Input({ className, ...props }: React.ComponentProps<"input">) {
  return (
    <input
      className={cn(
        "h-8 w-full min-w-0 cursor-text rounded-[var(--control-radius)] border border-input bg-card px-2.5 text-sm shadow-xs outline-none placeholder:text-muted-foreground/72 focus-visible:border-ring focus-visible:ring-2 focus-visible:ring-ring/24 disabled:opacity-64 dark:bg-input/32",
        className,
      )}
      data-slot="input"
      {...props}
    />
  );
}

export { Input };
