import { cva, type VariantProps } from "class-variance-authority";
import type * as React from "react";

import { cn } from "~/lib/utils";

const badgeVariants = cva(
  "inline-flex h-5 shrink-0 items-center justify-center gap-1 whitespace-nowrap rounded-sm border border-transparent px-1.5 font-medium text-xs [&_svg]:size-3 [&_svg]:shrink-0",
  {
    defaultVariants: { variant: "secondary" },
    variants: {
      variant: {
        default: "bg-primary text-primary-foreground",
        secondary: "bg-accent text-secondary-foreground",
        outline: "border-input bg-card text-foreground dark:bg-input/32",
        error: "bg-destructive/8 text-destructive-foreground dark:bg-destructive/16",
        warning: "bg-warning/10 text-warning-foreground dark:bg-warning/16",
        info: "bg-info/8 text-info-foreground dark:bg-info/16",
        success: "bg-success/8 text-success-foreground dark:bg-success/16",
      },
    },
  },
);

interface BadgeProps extends React.ComponentProps<"span">, VariantProps<typeof badgeVariants> {}

function Badge({ className, variant, ...props }: BadgeProps) {
  return <span className={cn(badgeVariants({ className, variant }))} data-slot="badge" {...props} />;
}

export { Badge, badgeVariants };
