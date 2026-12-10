import { LoaderCircle } from "lucide-react";

import { cn } from "~/lib/utils";

function Spinner({ className }: { className?: string }) {
  return <LoaderCircle aria-label="Working" className={cn("size-4 animate-spin", className)} role="status" />;
}

export { Spinner };
