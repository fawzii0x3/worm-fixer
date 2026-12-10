import { Copy, ExternalLink, Save } from "lucide-react";

import { PageHeader } from "~/components/text";
import { Alert, AlertDescription } from "~/components/ui/alert";
import { Button } from "~/components/ui/button";

interface ReportViewProps {
  report: string;
  busy: boolean;
  onCopy: () => void;
  onSave: () => void;
}

export function ReportView({ report, busy, onCopy, onSave }: ReportViewProps) {
  return (
    <div>
      <PageHeader
        actions={
          <>
            <Button disabled={busy} onClick={onCopy} variant="outline">
              <Copy /> Copy
            </Button>
            <Button disabled={busy} onClick={onSave} variant="outline">
              <Save /> Save
            </Button>
          </>
        }
        title="Machine report"
      >
        The report to share for this machine: what was scanned, what was found, what was removed and what
        is still open. It holds paths and reasons only, no file contents and no secrets.
      </PageHeader>

      <Alert className="mb-4">
        <ExternalLink />
        <div className="flex-1">
          <AlertDescription>
            Nothing is posted for you. Read the report, then share it yourself with whoever is running the incident.
          </AlertDescription>
        </div>
      </Alert>

      <pre className="selectable overflow-x-auto whitespace-pre-wrap break-words rounded-xl border bg-card p-4 font-mono text-xs leading-5 shadow-xs">
        {report}
      </pre>
    </div>
  );
}
