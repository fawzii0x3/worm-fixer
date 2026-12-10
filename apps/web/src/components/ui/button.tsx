import { cva, type VariantProps } from "class-variance-authority";
import type * as React from "react";

import { cn } from "~/lib/utils";

const buttonVariants = cva(
  "relative inline-flex shrink-0 cursor-pointer items-center justify-center gap-1.5 whitespace-nowrap rounded-[var(--control-radius)] border font-medium text-sm outline-none transition-[box-shadow,scale,background-color] active:scale-[0.97] focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-1 focus-visible:ring-offset-background disabled:pointer-events-none disabled:opacity-64 [&_svg]:pointer-events-none [&_svg]:size-4 [&_svg]:shrink-0",
  {
    defaultVariants: { size: "default", variant: "default" },
    variants: {
      size: {
        default: "h-8 px-3",
        sm: "h-7 px-2.5 text-xs [&_svg]:size-3.5",
        xs: "h-6 px-2 text-xs [&_svg]:size-3.5",
        lg: "h-9 px-3.5",
        icon: "size-7",
      },
      variant: {
        default: "border-primary bg-primary text-primary-foreground shadow-xs hover:bg-primary/90",
        destructive: "border-destructive bg-destructive text-white shadow-xs hover:bg-destructive/90",
        "destructive-outline":
          "border-destructive/30 bg-transparent text-destructive-foreground hover:bg-destructive/8 dark:hover:bg-destructive/16",
        outline: "border-input bg-card text-foreground shadow-xs hover:bg-accent/60 dark:bg-input/32",
        secondary: "border-transparent bg-secondary text-secondary-foreground hover:bg-accent",
        ghost: "border-transparent text-foreground hover:bg-accent",
        link: "h-auto border-transparent px-0 text-info-foreground underline-offset-4 hover:underline",
      },
    },
  },
);

interface ButtonProps extends React.ComponentProps<"button">, VariantProps<typeof buttonVariants> {}

function Button({ className, variant, size, type = "button", ...props }: ButtonProps) {
  return <button className={cn(buttonVariants({ className, size, variant }))} data-slot="button" type={type} {...props} />;
}

export { Button, buttonVariants };
