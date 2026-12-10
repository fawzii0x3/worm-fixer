import type * as React from "react";

import { cn } from "~/lib/utils";

function Checkbox({ className, ...props }: Omit<React.ComponentProps<"input">, "type">) {
  return (
    <input
      className={cn("size-4 shrink-0 cursor-pointer rounded-sm border-input accent-primary", className)}
      data-slot="checkbox"
      type="checkbox"
      {...props}
    />
  );
}

export { Checkbox };
