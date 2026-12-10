import type {
  ChecklistState,
  ExternalLinkId,
  GeneratedKey,
  RotationInventory,
  ScanResult,
  StepResult,
} from "@worm-fixer/contracts";
import { Copy, ExternalLink, KeyRound, Lock, RefreshCw, ShieldAlert } from "lucide-react";
import { useState } from "react";

import { bridge } from "~/bridge";
import { Mono, PageHeader, SectionTitle } from "~/components/text";
import { Alert, AlertDescription, AlertTitle } from "~/components/ui/alert";
import { Badge } from "~/components/ui/badge";
import { Button } from "~/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "~/components/ui/card";
import { Checkbox } from "~/components/ui/checkbox";
import { Input } from "~/components/ui/input";
import { Spinner } from "~/components/ui/spinner";
import { tildify } from "~/lib/utils";

const ACCOUNT_STEPS: Array<{ id: string; text: string; link?: ExternalLinkId; linkLabel?: string; copy?: "gh-logout" }> = [
  { id: "security-log", text: "Read the security log for pushes and sign-ins you did not make. It shows the IP address of each one.", link: "security-log", linkLabel: "Security log" },
  { id: "sessions", text: "Sign out every web and mobile session except this one.", link: "sessions", linkLabel: "Sessions" },
  { id: "tokens-classic", text: "Delete every classic personal access token, then recreate only the ones you need.", link: "tokens-classic", linkLabel: "Classic tokens" },
  { id: "tokens-fine", text: "Delete every fine-grained token the same way.", link: "tokens-fine", linkLabel: "Fine-grained tokens" },
  { id: "oauth-apps", text: "Revoke authorised OAuth apps, including GitHub CLI. Revoking GitHub CLI cancels every gh token on every device, which is what stops a copied one.", link: "oauth-apps", linkLabel: "OAuth apps" },
  { id: "github-apps", text: "Revoke authorised GitHub Apps you do not recognise.", link: "github-apps", linkLabel: "GitHub Apps" },
  { id: "gh-login", text: "Then sign gh out and in again for a fresh token. Signing out only removes the token from this machine; it does not cancel a stolen copy, the step above does.", copy: "gh-logout" },
  { id: "password", text: "Change your password and check that two-factor sign-in is on.", link: "security", linkLabel: "Password and 2FA" },
];

interface RotateViewProps {
  scan: ScanResult | null;
  inventory: RotationInventory | null;
  loading: boolean;
  home: string | null;
  checklist: ChecklistState;
  onRefresh: () => void;
  onCheck: (id: string, done: boolean) => void;
  onToast: (result: StepResult<unknown>) => void;
  onGoClean: () => void;
}

function Step({ n, title, children }: { n: number; title: string; children: React.ReactNode }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <span className="flex size-5 items-center justify-center rounded-full bg-accent font-medium text-xs tabular-nums">{n}</span>
          {title}
        </CardTitle>
      </CardHeader>
      <CardContent>{children}</CardContent>
    </Card>
  );
}

export function RotateView(props: RotateViewProps) {
  const { scan, inventory, loading, home, checklist } = props;
  const [passphrase, setPassphrase] = useState("");
  const [confirmPass, setConfirmPass] = useState("");
  const [working, setWorking] = useState<string | null>(null);

  const run = async (name: string, fn: () => Promise<StepResult<unknown>>, after?: (res: StepResult<unknown>) => void) => {
    setWorking(name);
    try {
      const res = await fn();
      props.onToast(res);
      after?.(res);
      if (res.ok) props.onRefresh();
    } finally {
      setWorking(null);
    }
  };

  const copy = async (kind: Parameters<typeof bridge.copyText>[0], arg?: string) => {
    props.onToast(await bridge.copyText(kind, arg));
  };

  // The main process remembers the replacement key, so a tab switch cannot turn it into an "old" one.
  const newKey: GeneratedKey | null = inventory?.newKey ?? null;
  const verified = inventory?.newKeyVerified ?? false;
  const gate = inventory?.gate ?? { ok: false, reason: "" };
  const blocked = !gate.ok;
  const passOk = passphrase.length >= 12 && passphrase === confirmPass;
  const oldKeys = inventory?.sshKeys.filter((k) => !k.isNew) ?? [];
  const oldGitHubKeys = inventory?.githubKeys.filter((k) => !k.isNew) ?? [];
  const account = inventory?.accounts.find((a) => a.login === inventory.login);
  const exposed = scan?.envFiles.filter((e) => e.inFlaggedRepo) ?? [];
  const otherEnv = scan?.envFiles.filter((e) => !e.inFlaggedRepo) ?? [];

  return (
    <div>
      <PageHeader
        actions={
          <Button disabled={loading} onClick={props.onRefresh} variant="outline">
            {loading ? <Spinner /> : <RefreshCw />} Refresh
          </Button>
        }
        title="Rotate keys"
      >
        Revoking tokens did not stop the forged pushes: an SSH key without a passphrase had been copied. Replace the
        key, then every token and session, then the secrets in .env files. Do it last, on a machine with nothing left
        running.
      </PageHeader>

      {inventory && blocked ? (
        <Alert className="mb-4" variant="warning">
          <ShieldAlert />
          <div className="flex-1">
            <AlertTitle>Not yet</AlertTitle>
            <AlertDescription>{gate.reason}</AlertDescription>
          </div>
          <Button onClick={props.onGoClean} size="sm" variant="outline">
            {scan ? "Go to Clean" : "Go to Find"}
          </Button>
        </Alert>
      ) : null}

      {inventory?.notes.map((note) => (
        <Alert className="mb-3" key={note}>
          <Lock />
          <AlertDescription>{note}</AlertDescription>
        </Alert>
      ))}

      {!inventory ? (
        <div className="flex items-center gap-2 text-muted-foreground">
          <Spinner /> Reading keys
        </div>
      ) : (
        <>
          <SectionTitle hint={inventory.login ? `Signed in to GitHub as ${inventory.login}${account?.protocol ? `, git over ${account.protocol}` : ""}` : undefined}>
            SSH keys on this machine
          </SectionTitle>
          {inventory.sshKeys.length === 0 ? (
            <p className="text-muted-foreground">No private keys in ~/.ssh.</p>
          ) : (
            <Card className="divide-y">
              {inventory.sshKeys.map((key) => (
                <div className="flex items-center gap-3 px-3.5 py-2.5" key={key.file}>
                  <KeyRound className="size-4 shrink-0 text-muted-foreground" />
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <Mono className="text-sm">{tildify(key.file, home)}</Mono>
                      {key.isNew ? <Badge variant="info">New</Badge> : null}
                      {key.hasPassphrase === false ? <Badge variant="error">No passphrase</Badge> : null}
                      {key.hasPassphrase === true ? <Badge variant="success">Passphrase set</Badge> : null}
                      {key.onGitHub ? <Badge variant="outline">On your GitHub account</Badge> : null}
                    </div>
                    <div className="selectable text-muted-foreground text-xs">
                      {key.type} · {key.fingerprint ?? "no fingerprint"} · changed {key.modified.slice(0, 10)}
                    </div>
                  </div>
                </div>
              ))}
            </Card>
          )}
          {account?.protocol === "https" ? (
            <p className="mt-2 text-muted-foreground text-xs">
              Git talks to GitHub over https here, so the token gh holds is the credential that pushes. Do the account
              steps below even if you replace the SSH key.
            </p>
          ) : null}

          <SectionTitle>Replace the SSH key</SectionTitle>
          <div className="flex flex-col gap-3">
            <Step n={1} title="Create a new key with a passphrase">
              {newKey ? (
                <div>
                  <Mono className="block">{tildify(newKey.file, home)}</Mono>
                  <Mono className="block text-muted-foreground">{newKey.fingerprint}</Mono>
                </div>
              ) : (
                <form
                  className="flex flex-col gap-2"
                  onSubmit={(event) => {
                    event.preventDefault();
                    if (!passOk || blocked) return;
                    void run("generate", () => bridge.generateKey(passphrase), (res) => {
                      if (res.ok) {
                        setPassphrase("");
                        setConfirmPass("");
                      }
                    });
                  }}
                >
                  <p className="text-muted-foreground">
                    An ed25519 key in ~/.ssh. The passphrase encrypts it on disk, so a copied file is useless by itself.
                    Use at least 12 characters and keep it in your password manager.
                  </p>
                  <div className="flex max-w-xl gap-2">
                    <Input aria-label="Passphrase" autoComplete="new-password" disabled={blocked} onChange={(e) => setPassphrase(e.target.value)} placeholder="Passphrase" type="password" value={passphrase} />
                    <Input aria-label="Repeat passphrase" autoComplete="new-password" disabled={blocked} onChange={(e) => setConfirmPass(e.target.value)} placeholder="Repeat it" type="password" value={confirmPass} />
                    <Button disabled={blocked || !passOk || working !== null} type="submit">
                      {working === "generate" ? <Spinner /> : null} Create key
                    </Button>
                  </div>
                  {confirmPass && passphrase !== confirmPass ? <p className="text-destructive-foreground text-xs">The two do not match.</p> : null}
                </form>
              )}
            </Step>

            <Step n={2} title="Add it to GitHub and check it is there">
              {!newKey ? (
                <p className="text-muted-foreground">Create the key first.</p>
              ) : (
                <div className="flex flex-col gap-2.5">
                  <div className="flex flex-wrap items-center gap-2">
                    {inventory.canManageKeys ? (
                      <Button disabled={working !== null || verified} onClick={() => void run("add", () => bridge.addKeyToGitHub(newKey.pubFile))}>
                        {working === "add" ? <Spinner /> : null} Add with gh
                      </Button>
                    ) : null}
                    <Button onClick={() => void copy("public-key", newKey.pubFile)} variant="outline">
                      <Copy /> Copy public key
                    </Button>
                    <Button onClick={() => void bridge.openLink("ssh-new")} variant="outline">
                      <ExternalLink /> Paste it on GitHub
                    </Button>
                    {!inventory.canManageKeys ? (
                      <Button onClick={() => void copy("refresh-scope")} variant="ghost">
                        <Copy /> Copy the command that lets gh do it
                      </Button>
                    ) : null}
                  </div>
                  <div className="flex items-center gap-2">
                    <Button
                      disabled={working !== null}
                      onClick={() => void run("verify", () => bridge.verifyKeyOnGitHub(newKey.pubFile))}
                      variant="outline"
                    >
                      {working === "verify" ? <Spinner /> : null} Check GitHub has it
                    </Button>
                    {verified ? <Badge variant="success">On your account</Badge> : <span className="text-muted-foreground text-xs">Old keys stay until this passes.</span>}
                  </div>
                </div>
              )}
            </Step>

            <Step n={3} title="Remove the old keys from GitHub">
              {oldGitHubKeys.length === 0 ? (
                <p className="text-muted-foreground">
                  {inventory.login ? "No other SSH keys are listed on your account." : "Sign gh in to list the keys on your account."}
                </p>
              ) : (
                <div className="flex flex-col divide-y">
                  {oldGitHubKeys.map((key) => (
                    <div className="flex items-center gap-3 py-2 first:pt-0 last:pb-0" key={key.id}>
                      <div className="min-w-0 flex-1">
                        <div className="font-medium">{key.title ?? `Key ${key.id}`}</div>
                        <div className="selectable text-muted-foreground text-xs">
                          {key.createdAt ? `Added ${key.createdAt.slice(0, 10)}` : "Date unknown"}
                          {key.localFile ? ` · matches ${tildify(key.localFile, home)}` : " · not on this machine"}
                        </div>
                      </div>
                      {inventory.canManageKeys ? (
                        <Button disabled={working !== null} onClick={() => void run(`remove-${key.id}`, () => bridge.removeGitHubKey(key.id))} size="sm" variant="destructive-outline">
                          Remove from GitHub
                        </Button>
                      ) : (
                        <Button onClick={() => void bridge.openLink("ssh-keys")} size="sm" variant="outline">
                          <ExternalLink /> Remove on GitHub
                        </Button>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </Step>

            <Step n={4} title="Retire the old key files and switch ssh to the new one">
              <div className="flex flex-col gap-2.5">
                {oldKeys.length === 0 ? <p className="text-muted-foreground">No older key files in ~/.ssh.</p> : null}
                {oldKeys.map((key) => (
                  <div className="flex items-center gap-3" key={key.file}>
                    <Mono className="min-w-0 flex-1">{tildify(key.file, home)}</Mono>
                    <Button disabled={working !== null} onClick={() => void run(`retire-${key.file}`, () => bridge.retireLocalKey(key.file))} size="sm" variant="destructive-outline">
                      Move out of ~/.ssh
                    </Button>
                  </div>
                ))}
                {newKey ? (
                  <div className="flex flex-wrap items-center gap-2 border-t pt-2.5">
                    {inventory.sshConfigHasGitHub ? (
                      <span className="text-muted-foreground text-xs">
                        ~/.ssh/config already has a github.com block. Point its IdentityFile at the new key by hand.
                      </span>
                    ) : (
                      <Button disabled={working !== null} onClick={() => void run("config", () => bridge.appendSshConfig(newKey.file))} variant="outline">
                        Use the new key for github.com
                      </Button>
                    )}
                    <Button onClick={() => void copy("ssh-test")} variant="ghost">
                      <Copy /> Copy the test command
                    </Button>
                  </div>
                ) : null}
              </div>
            </Step>
          </div>

          <SectionTitle hint="These happen on github.com. Tick each one as you finish it.">GitHub tokens and sessions</SectionTitle>
          <Card className="divide-y">
            {ACCOUNT_STEPS.map((step) => (
              <label className="flex cursor-pointer items-start gap-3 px-3.5 py-2.5" key={step.id}>
                <Checkbox checked={Boolean(checklist[`account:${step.id}`])} className="mt-0.5" onChange={(e) => props.onCheck(`account:${step.id}`, e.target.checked)} />
                <span className="flex-1">{step.text}</span>
                {step.link ? (
                  <Button onClick={() => void bridge.openLink(step.link!)} size="sm" variant="outline">
                    <ExternalLink /> {step.linkLabel}
                  </Button>
                ) : null}
                {step.copy ? (
                  <Button onClick={() => void copy(step.copy!)} size="sm" variant="outline">
                    <Copy /> Copy command
                  </Button>
                ) : null}
              </label>
            ))}
          </Card>

          <SectionTitle hint="Paths only. The app never opens these files.">Secrets in .env files</SectionTitle>
          {!scan ? (
            <p className="text-muted-foreground">Scan first to list them.</p>
          ) : exposed.length === 0 ? (
            <p className="text-muted-foreground">
              No .env file sits in a checkout with findings. {otherEnv.length} other .env file{otherEnv.length === 1 ? "" : "s"} found;
              rotate their secrets too if dev or build ever ran on an infected checkout on this machine.
            </p>
          ) : (
            <>
              <p className="mb-2 text-muted-foreground">
                These sit in checkouts with findings. Treat every secret in them as read: issue new values at each
                provider, then tick the file. {otherEnv.length} other .env file{otherEnv.length === 1 ? "" : "s"} found elsewhere.
              </p>
              <Card className="divide-y">
                {exposed.map((env) => (
                  <label className="flex cursor-pointer items-center gap-3 px-3.5 py-2" key={env.path}>
                    <Checkbox checked={Boolean(checklist[`env:${env.path}`])} onChange={(e) => props.onCheck(`env:${env.path}`, e.target.checked)} />
                    <Mono>{tildify(env.path, home)}</Mono>
                  </label>
                ))}
              </Card>
            </>
          )}
        </>
      )}
    </div>
  );
}
