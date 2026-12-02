# Share code

Let someone who set up sshproxy hand a working setup to family and
non-technical friends: they paste one piece of text and they're online.

## Why

Adding a server still means knowing an address and a password, and the
password is kept in memory only, so it's asked again after every restart.
For family and friends who don't know what SSH is, that's too much. The
person who set up sshproxy (the sharer) should do all of it once; the
person they share with (the recipient) should only paste a share code.

## Goals

- Recipient: copy the share code from a chat, open sshproxy, confirm once,
  done. No address, no password, no host key question, no routing; the
  system proxy and start at login are switched on for them, and a restart
  needs nothing.
- Each recipient gets a key of their own that can only forward traffic,
  not log in to a shell.
- The sharer can see who has access and take it away from one person
  without affecting anyone else.

## Non-goals

- Updating a recipient's setup after sharing. To change servers, share
  again; the recipient pastes the new code. (Considered: let the
  restricted key read a config file on the server through `command=`.
  Rejected for now: it only helps while the server is still reachable,
  which is exactly when updates matter least.)
- Phones. sshproxy is desktop only.
- A simpler panel for recipients. They get the normal one.
- A separate distribution server. The SSH server's `authorized_keys` is the
  only place access is granted and revoked.
- Command line import.

## Approaches

- **Per-recipient restricted key, managed from the sharer's sshproxy
  (chosen).** The sharer's app adds one `authorized_keys` line per
  recipient over its existing SSH connection. Nothing runs on the server;
  revoking is deleting that line.
- **Bundle the sharer's own password or key.** Least code, but every
  recipient gets full shell access, and access can only be taken away from
  everyone at once by changing the password. Rejected.
- **A separate server that hands out configs.** Needs hosting, accounts and
  HTTPS, is one more thing that can go down or be blocked, and adds nothing
  over `authorized_keys` for granting and revoking. Rejected; it only makes
  sense at a scale (many users, several admins, accounting) this isn't for.

Delivery as a text share code, not a file or link: text goes through any
chat app, needs no file association (painful for unsigned Windows apps),
and chat apps don't open `sshproxy://` links.

## Behavior

### Sharing (sharer)

- The panel has **Share** (next to Add server). The form asks for a name
  for the recipient (e.g. "Mom") and which servers to share, all ticked by
  default.
- A server can't be shared (shown unticked and disabled, with the reason)
  when:
  - it isn't connected right now;
  - it goes through a jump host or a `ProxyCommand` (the recipient would
    need access to that too);
  - its SSH server isn't OpenSSH 7.2 or newer (from the version string;
    `restrict` needs 7.2, Dropbear doesn't have it);
  - it was itself set up from a share code (its login is a restricted key
    that can't change `authorized_keys`).
- A server logged in to as `root` is shared through an ordinary account
  named `sshproxy`, not root's own `authorized_keys`: the restricted key
  can still forward to the login's Unix sockets (e.g. `docker.sock`) and
  open remote forwards, which `authorized_keys` options can't switch off,
  and as root that is root on the server. Over the root connection,
  sshproxy creates the account on the first share if it doesn't exist
  (`useradd -m -s /bin/sh`, or `adduser -D` on Alpine; password `*`, which
  allows key logins even with `UsePAM no`), writes the key line to
  `~sshproxy/.ssh/authorized_keys` and hands the directory to the account;
  the share code names `sshproxy` as the user. An existing `sshproxy`
  account is reused. Listing and revoking read that file instead of
  root's. sshproxy doesn't touch `sshd_config`: a mistake there can lock
  the sharer out. The guide shows an optional `Match User` block
  (`AllowTcpForwarding local`, `AllowStreamLocalForwarding no`).
- On **Create**, sshproxy:
  1. generates an ed25519 key pair in memory;
  2. on each chosen server, over the sharer's existing connection, appends
     to `~/.ssh/authorized_keys`, or `~sshproxy/.ssh/authorized_keys` for
     a root login (creating `.ssh` 0700 and the file 0600 if needed):
     ```
     restrict,port-forwarding,command="echo This key only works with sshproxy" ssh-ed25519 AAAA... sshproxy-share:Mom
     ```
     `restrict` turns everything off, `port-forwarding` turns forwarding
     back on, and the forced command means no shell;
  3. shows the share code with a **Copy** button and a line saying: anyone
     with this code can use your servers as a proxy; send it in a private
     chat.
- If adding the line fails on a server (e.g. the sharer's own login is
  itself restricted), lines already added on other servers for this share
  are removed again and the error is shown.
- The name must be unique among existing shares on all connected servers
  and is stored as the key comment `sshproxy-share:<name>`, so it can't
  contain whitespace or control characters.
- The remote script prints a marker on success and the app checks for it,
  not just the exit status: a forced command would exit 0 without doing
  anything.
- The scripts run through `sh -c` so they work whatever the login shell is
  (csh, fish, ...). Reading fails if the file exists but can't be read,
  rather than looking empty (writing that back would lock the sharer out),
  and it prints a start marker so whatever the login shell's rc files
  print isn't taken for part of the file.
  Writing goes to a temp file that only replaces `authorized_keys` once all
  the expected bytes arrived, so a dropped connection can't leave half a
  file.

### Sharing again with the same person

- Each share in the list has **Share again** (e.g. after the sharer added
  a server). The sharer's app doesn't keep
  recipients' private keys, so a new code always needs a new key.
- It opens the Share form with the name fixed and that share's servers
  ticked. On **Create**, the old line is replaced by the new one in one
  step on servers that had it, and added on newly ticked ones; unticking a
  server removes the line there. Servers that aren't connected keep the
  old line and are named in the result ("not checked: hk"). The old code
  stops working on the recipient's next connection (OpenSSH doesn't close
  connections that are already open); then they see "Ask for a new share
  code" until they paste the new one.
  (Decided by the sharer: keeping both keys valid would avoid that gap but
  leave two entries per person to clean up by hand.)

### What the share code carries

- The chosen servers: name, host, port, user, and the server's host key
  (from the sharer's live connection).
- The private key (one key for all chosen servers).
- Not the sharer's routing rules or backup chains. Rule lists can be far
  too long for a chat message (a China IP list is ~8,500 lines, a domain
  list ~70,000: tens to hundreds of KB even compressed), cutting them
  would change which rule matches first, and they are often personal (an
  office network). Without rules the recipient's traffic goes through the
  fastest shared server, local addresses directly; they can add rules in
  their own panel.

The code is a fixed prefix (`sshproxy1:`) plus base64url of the encoded
data, so it is one line that survives chat apps and can be recognized.
Format details are left to the builder; it should stay a few hundred
characters.

### Seeing and revoking shares (sharer)

- The Share section lists shares by reading the `sshproxy-share:` lines
  from `authorized_keys` on each connected server. Nothing about shares is
  stored locally, so the list is always what the servers actually allow.
- **Revoke** on a share removes its line from every connected server that
  has it. Servers that aren't connected couldn't be checked, so they are
  named ("not checked: hk") for the sharer to revoke there later.
  Removing the line doesn't close a connection that is already open, so
  the revoked person keeps working until their sshproxy reconnects
  (restart, network change); it takes effect on their next connection.

### Importing (recipient)

- When the panel opens with an empty config (the file, not the setup that
  may still be starting) and the clipboard holds a share code, it asks
  right away: "Set up sshproxy from this share code?" listing the servers it contains. The Go side reads the clipboard (Wails)
  so this works without a click; the browser fallback can't read it.
- The panel always has **I have a share code** with a box to paste into:
  prominent when there are no servers yet, otherwise next to **Add
  server** (getting a code adds servers, it isn't sharing). The "access
  removed" message has a **Paste a new share code** button. A recipient,
  who has nothing to share, doesn't see the Share section at all.
- On confirm, sshproxy:
  - writes the private key to `<config dir>/sshproxy/keys/share` (0600,
    dir 0700) and replaces any old one;
  - adds the host keys to `known_hosts`, so the first connection asks
    nothing; an existing different key for the same host is an error, not
    an overwrite;
  - replaces the whole config with the shared servers (each with
    `identity` pointing at the key), with no chains or rules. If the config wasn't
    empty, it asks first ("This replaces your current servers and rules");
  - switches on the system proxy and start at login.
- Servers set up from a share log in with the share key only: no agent,
  no default keys, no password or keyboard-interactive. The config marks
  them (e.g. `shared: true` on the proxy). A recipient can't answer a
  password question, and agent keys tried first could use up the server's
  MaxAuthTries. When the server rejects the key, the panel says: "Your
  access was removed or changed. Ask for a new share code." and doesn't
  retry. The other shared servers keep working (one the sharer couldn't
  check may still let the recipient in).
- A code that doesn't parse, or has an unknown prefix version, gets a plain
  message ("This isn't a complete sshproxy share code. Ask for it again.").

## Security

- A share code is a credential. The forced command and `restrict` limit it
  to forwarding: the recipient can reach anything the server can reach,
  including the server's own localhost services, and can open remote
  forwards on the server's loopback (`permitlisten` would close that but
  makes OpenSSH older than 7.8 reject the whole line). Accepted for family
  use; revocation is per person.
- Only `~/.ssh/authorized_keys` is managed; servers with a different
  `AuthorizedKeysFile` aren't supported (README notes it).
- The host key travels in the code, so the recipient's first connection is
  verified rather than trust-on-first-use.

## Left to the builder

- Share code encoding and how the key is serialized.
- Running the remote commands (one SSH session per server, POSIX `sh`);
  appending and removing lines without breaking file mode or other lines.
- Panel layout of the Share section and the import dialog, following the
  existing panel style.
- README: a short "Share with family" section for the sharer, and one line
  for the recipient at the top of the desktop part.
