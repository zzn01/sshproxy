# Sharing sshproxy with family and friends

If you have sshproxy working with your own server, you can hand a working
setup to family or friends. You send them one piece of text, a **share
code**; they paste it and they're online. They never see an address or a
password, and you can take their access away at any time, one person at a
time.

- [For the person sharing](#for-the-person-sharing)
- [For the person receiving a code](#for-the-person-receiving-a-code)
- [What it does on your server](#what-it-does-on-your-server)
- [Security](#security)
- [Problems and messages](#problems-and-messages)

## For the person sharing

### Before you start

Sharing works with a server that:

- is **connected** in sshproxy right now;
- runs **OpenSSH 7.2 or newer** on Linux, macOS or BSD. Almost every
  server from the last ten years does. Windows SSH servers and Dropbear
  (found on some routers) don't work;
- is reached directly, not through a **jump host** or a `ProxyCommand`;
- you log in to with a normal account, one that can change its own
  `~/.ssh/authorized_keys`.

A server that can't be shared is shown greyed out in the Share form with
the reason next to it.

### If you log in as root

People you share with can reach whatever the account they log in to can
reach. Root can reach root-only services on the server, such as Docker's
`/var/run/docker.sock`, which is as good as root on the server. So when
you log in as **root**, sshproxy doesn't add keys to root's own file: it
creates an ordinary account named `sshproxy` on the server (no password,
no sudo) the first time you share, and the people you share with log in
to that account instead. Nothing to do on your side.

For servers you log in to with an ordinary account, people log in to
that account.

Optionally, you can go further and stop shared keys from opening ports on
the server or reaching its local sockets at all. Add this to the **end**
of `/etc/ssh/sshd_config` (if you don't log in as root, use your own
account's name instead of `sshproxy`, unless you use `ssh -R` or socket
forwarding with it yourself):

```
Match User sshproxy
    AllowTcpForwarding local
    AllowStreamLocalForwarding no
```

and reload the SSH service, which doesn't drop open connections:

```sh
sshd -t && systemctl reload ssh     # RHEL, Fedora: sshd; Alpine: rc-service sshd reload
```

sshproxy works the same with it.

### Share

1. Open sshproxy. In **Share with family and friends**, click **Share**.
2. Type a name for the person, for example `Mom`. Each person gets their
   own name. It can be up to 32 characters, in any language, without
   spaces.
3. Tick the servers they may use. All the servers that can be shared are
   ticked to begin with.
4. Click **Create**. sshproxy adds a key for this person to each ticked
   server and shows the share code.
5. Click **Copy** and send the code in a private chat.

The code carries only the servers, not your routing rules or backup
chains: rule lists can be far too long for a chat message, and they're
often yours alone (an office network, for example). Their sshproxy sends
everything through the fastest of the shared servers, and the local
network directly. They can add rules in their own window if they want.

A message you can send along with the code:

> Download sshproxy for your computer from
> https://github.com/zzn01/sshproxy#1-get-the-file-for-your-computer and
> open it. Copy the code below first; sshproxy will ask whether to set up
> from it. Click **Set up** and you're done.

### See who has access

The **Share with family and friends** section lists each person and the
servers that let them in. sshproxy keeps nothing about shares on your
computer: the list is read from your servers each time, so it shows what
the servers really allow.

### Share again

Use **Share again** next to a person when something changed, for example
you added a server or a server moved to a new address. It opens the Share
form for that person with their servers ticked; tick or untick servers
and click **Create**.

They get a **new** code, and their old code stops working, so send them
the new one. Unticked servers lose their key.

### Revoke

Click **Revoke** next to a person. Their key is removed from every
connected server; nobody else is affected.

It takes effect the next time **their** sshproxy connects, for example
after they restart the computer or their network changes. A connection
that is already open isn't cut (restarting the SSH service doesn't cut
it either; rebooting the server does).

### "Not checked"

sshproxy can only change servers that are connected. When you share
again or revoke while a server is down, that server is listed as **not
checked: name**. It still has the old key. When the server is back,
the person shows up in the list again for that server; click **Revoke**
or **Share again** once more.

To remove a key without sshproxy, log in to the server and delete the line
that ends in `sshproxy-share:<name>` from `~/.ssh/authorized_keys`
(`~sshproxy/.ssh/authorized_keys` if you log in as root).

## For the person receiving a code

1. Download sshproxy for your computer and open it, see
   [Desktop app](../README.md#desktop-app) steps 1 and 2.
2. Copy the share code you were sent. If you copied it **before** opening
   sshproxy, sshproxy asks right away: "Set up sshproxy from this share
   code?" with the servers it contains. Click **Set up**.
3. If it doesn't ask, click **I have a share code** (in the middle of the
   window when you have no servers, otherwise next to **Add server**),
   paste the code and click **Continue**, then **Set up**.

That's all. sshproxy switches on **System proxy** and **Start at login**
for you, so it keeps working after a restart without you doing anything.
You won't be asked for a password.

Good to know:

- **You already had servers?** Setting up from a code replaces your
  servers and rules. sshproxy warns you first: "This replaces your current
  servers and rules".
- **Got a new code?** Click **I have a share code** and paste it. It
  replaces the old one. When your access was removed, the red message at
  the top has a **Paste a new share code** button that does the same.
- **Linux in the browser instead of a window** (older systems, see
  [Open it](../README.md#2-open-it)): sshproxy can't read the clipboard
  there, so use **I have a share code**. **Start at login** isn't
  available there either: add sshproxy to your desktop's startup
  applications instead.
- **Linux desktops other than GNOME and KDE**: if **System proxy** stays
  off after setting up, click **Set up by hand** to see the **Server** and
  **Port** to enter in your system settings.
- What the system proxy covers (browsers yes, terminal commands no) is the
  same as for anyone, see
  [What System proxy covers](../README.md#what-system-proxy-covers-and-what-it-doesnt).

Where things are saved, if you're curious:

| | Config | Key |
|---|---|---|
| macOS | `~/Library/Application Support/sshproxy/config.yaml` | `…/sshproxy/keys/share` |
| Windows | `%AppData%\sshproxy\config.yaml` | `%AppData%\sshproxy\keys\share` |
| Linux | `~/.config/sshproxy/config.yaml` | `~/.config/sshproxy/keys/share` |

The server addresses and their host keys are added to `~/.ssh/known_hosts`
so that the first connection doesn't ask anything.

## What it does on your server

Nothing is installed and no program runs on the server. For each person,
sshproxy adds one line to `~/.ssh/authorized_keys` of the account you log
in with, or of the `sshproxy` account if you log in as root
([why](#if-you-log-in-as-root)):

```
restrict,port-forwarding,command="echo This key only works with sshproxy" ssh-ed25519 AAAA… sshproxy-share:Mom
```

- `restrict` switches off everything (shell, file copy, agent and X11
  forwarding); `port-forwarding` switches forwarding back on; the forced
  command means trying to log in with the key only prints "This key only
  works with sshproxy".
- Every other line in the file is left exactly as it was. The file is
  replaced only once the complete new version has arrived, so a dropped
  connection can't leave half a file. The commands run under `sh`
  whatever your login shell is (bash, zsh, dash, ash, tcsh, fish).
- As root, the first share creates the `sshproxy` account with `useradd`
  (or `adduser` on Alpine) and hands it its `.ssh` directory. Revoking
  leaves the account in place, with no keys; remove it with
  `userdel -r sshproxy` if you stop sharing.
- Only `~/.ssh/authorized_keys` is used. If your server's `sshd_config`
  sets a different `AuthorizedKeysFile`, sharing won't work there.

## Security

- **A share code is a password.** Anyone who has it can use your server
  as a proxy until you revoke it. Send it in a private chat, not a group
  or a public post. If it leaks, click **Share again** (the leaked code
  stops working) or **Revoke**.
- The key can't log in to a shell, but it can reach anything your server
  can reach, including services that only listen on the server itself
  (`localhost`). Unless you add the
  [optional `sshd_config` lines](#if-you-log-in-as-root), it can also
  open ports above 1024 on the server and reach the local sockets of the
  account it logs in to. That's fine for family; don't share with people
  you don't trust.
- Each person has their own key: revoking one never affects another.
- The share code contains the server's host key, so the recipient's first
  connection is checked, not trusted blindly.
- Traffic from a shared code counts against your server's bandwidth, and
  sites see your server's address.

## Problems and messages

| Message | What it means and what to do |
|---|---|
| **This isn't a complete sshproxy share code. Ask for it again.** | Part of the code got lost when copying, or it isn't a share code. Ask for it again and copy all of it; it starts with `sshproxy1:`. |
| **Your access was removed or changed. Ask for a new share code.** | The person who shared revoked your access or shared again. Ask them for the new code, then click **Paste a new share code** in the message. Servers that still let you in keep working meanwhile. |
| **the identity of … has CHANGED** when setting up | Your computer already knows a different key for this server address: the server was reinstalled, or someone is intercepting the connection. Nothing was changed. Ask the person who shared before going on. |
| **not connected** next to a server in the Share form | sshproxy isn't connected to it right now. Wait for it to connect, or check it in the **Servers** list. |
| **needs OpenSSH 7.2 or newer** | The server's SSH software is too old, or it isn't OpenSSH (Windows, Dropbear). It can't be shared. |
| **goes through a jump host** | The person would need access to the jump host too. Not supported. |
| **set up from a share code** | You got this server from someone else's code; only they can share it. |
| **this login can't change the server's keys** | The account you log in with can't write `~/.ssh/authorized_keys` (for example it's itself a restricted key). Log in with your normal account. |
| **"Mom" is already shared** | That name is in use. Pick another name, or use **Share again** for that person. |
