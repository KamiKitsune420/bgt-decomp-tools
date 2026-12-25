import subprocess
import os
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
# Find the repository root from wherever this script lives (root or a subfolder like scripts/),
# by asking git rather than guessing from the folder depth.
def _find_repo_dir():
    try:
        top = subprocess.run(["git", "rev-parse", "--show-toplevel"], cwd=SCRIPT_DIR, capture_output=True, text=True).stdout.strip()
        if top:
            return os.path.abspath(top)
    except Exception:
        pass
    return SCRIPT_DIR
REPO_DIR = _find_repo_dir()

TITLE = "Repository Git Tools"

def ask(prompt, enter_yes=False):
    # With enter_yes, a bare Enter counts as Y, and the prompt says so in words, since a screen reader doesn't voice capitals.
    answer = input(f"{prompt} {'(Y/N, Enter for yes)' if enter_yes else '(Y/N)'}: ").strip().upper()
    return answer == "Y" or (enter_yes and answer == "")

def run(args, capture=False):
    return subprocess.run(args, cwd=REPO_DIR, capture_output=capture, text=True)

def run_out(args):
    return run(args, capture=True).stdout.strip()

def clip(text):
    subprocess.run("clip", input=text.strip(), text=True)

# ── Commit ────────────────────────────────────────────────────────────────────

def _upstream():
    # The current branch's configured upstream (e.g. origin/main), or None if it has none.
    # This is the correct reference for "what have I not pushed"; origin/HEAD is not, because
    # it always names the remote's default branch regardless of the branch you are actually on.
    res = run(["git", "rev-parse", "--abbrev-ref", "@{upstream}"], capture=True)
    if res.returncode != 0:
        return None
    return res.stdout.strip() or None

def unpushed_count():
    # Returns the count, or None meaning "no upstream set, so it cannot be known" -- callers
    # must tell None apart from 0, because 0 means nothing to push and None means we don't know.
    up = _upstream()
    if up is None:
        return None
    out = run_out(["git", "log", f"{up}..HEAD", "--oneline"])
    return len([l for l in out.splitlines() if l.strip()])

def do_commit():
    # --untracked-files=all expands untracked folders to their individual files, so the
    # count matches what "git add -A" will actually stage. Without it, git collapses an
    # untracked directory (e.g. other/) to one line and the number undercounts the files.
    status = run_out(["git", "status", "--short", "--untracked-files=all"])
    changes = len([l for l in status.splitlines() if l.strip()])
    print(f"Changes: {changes}")
    print()
    if changes == 0:
        print("No changes to commit.")
        return
    print(status)
    print()
    if not ask("Do you want to commit?"):
        print("Cancelled.")
        return
    # The summary, confirmed on its own, Enter meaning yes: a blank one or No cancels.
    print()
    summary = input("Commit summary: ").strip()
    if not summary:
        print("Summary cannot be empty. Cancelled.")
        return
    print()
    print(f"Summary: {summary}")
    if not ask("Is this correct?", enter_yes=True):
        print("Cancelled.")
        return
    # Then the description, confirmed on its own too, "none" when left blank: No cancels.
    print()
    print("Commit description (enter lines one by one, blank line to finish):")
    desc_lines = []
    while True:
        line = input(f"Line {len(desc_lines) + 1}: ")
        if not line.strip():
            break
        desc_lines.append(line)
    description = "\n".join(desc_lines)
    print()
    print(f"Description: {description if description else 'none'}")
    if not ask("Is this correct?"):
        print("Cancelled.")
        return
    print()
    run(["git", "add", "-A"])
    args = ["git", "commit", "-m", summary]
    if description:
        args += ["-m", description]
    result = run(args)
    if result.returncode != 0:
        print("ERROR: Commit failed.")
        return
    print()
    print(f"Committed {changes} file(s).")
    print()
    if not ask("Do you want to push?"):
        print("Changes committed but not pushed.")
        return
    print()
    result = run(["git", "push"])
    if result.returncode != 0:
        print("ERROR: Push failed.")
    else:
        print("Push complete.")

def do_undo(unpushed):
    if unpushed == 0:
        print("Nothing to undo. All commits have been pushed.")
        return
    if unpushed is None:
        print("Warning: this branch has no upstream set, so I cannot confirm the last")
        print("commit is unpushed. Undoing one you already pushed will desync the remote.")
        print()
    last_msg = run_out(["git", "log", "-1", "--format=%s"])
    print(f"Last commit: {last_msg}")
    print()
    if not ask("Undo this commit? Your changes will remain staged."):
        print("Cancelled.")
        return
    result = run(["git", "reset", "--soft", "HEAD~1"])
    if result.returncode != 0:
        print("ERROR: Undo failed.")
    else:
        print("Commit undone. Your changes are still staged.")

def do_push(unpushed):
    up = _upstream()
    if up is None:
        print("This branch has no upstream set, so I cannot list what is unpushed.")
        if not ask("Run git push anyway? (it may set the upstream for you)"):
            print("Cancelled.")
            return
        result = run(["git", "push"])
        print("Push complete." if result.returncode == 0 else "ERROR: Push failed.")
        return
    if unpushed == 0:
        print("Nothing to push. All commits are already on the remote.")
        return
    log = run_out(["git", "log", f"{up}..HEAD", "--oneline"])
    print(f"Unpushed commits ({unpushed}):")
    print()
    print(log)
    print()
    if not ask("Push these commits to the remote?"):
        print("Cancelled.")
        return
    result = run(["git", "push"])
    if result.returncode != 0:
        print("ERROR: Push failed.")
    else:
        print("Push complete.")

def do_history():
    raw = run_out(["git", "log", "-50", "--decorate-refs=refs/tags", "--format=%h~%ar~%s%d"])
    commits = []
    print()
    print("Last 50 commits:")
    print()
    for i, line in enumerate(raw.splitlines(), 1):
        parts = line.split("~", 2)
        if len(parts) < 3:
            continue
        sha, date, msg = parts
        commits.append((sha, msg))
        print(f"  {i}. {sha}  {msg}  (Time: {date})")
    print()
    pick = input("Select a commit number (or 0 to go back): ").strip()
    if pick == "0" or pick == "":
        return
    try:
        index = int(pick) - 1
        if index < 0 or index >= len(commits):
            raise ValueError
    except ValueError:
        print("Invalid selection.")
        return
    sha, msg = commits[index]
    print()
    print(f"Selected: {sha} {msg}")
    commit_menu(sha, msg)

def commit_menu(sha, msg):
    while True:
        print()
        print("========================")
        print(" Commit Options")
        print("========================")
        print(" 1. Show description")
        print(" 2. Copy SHA")
        print(" 3. Create tag")
        print(" 4. Copy tag")
        print(" 5. Reset to this commit")
        print(" 6. Go back")
        print("========================")
        choice = input("Choose an option: ").strip()
        print()
        if choice == "1":
            show_desc(sha)
        elif choice == "2":
            copy_sha(sha)
        elif choice == "3":
            create_tag(sha)
        elif choice == "4":
            copy_tag(sha)
        elif choice == "5":
            if do_reset(sha):
                return
        elif choice == "6":
            do_history()
            return
        else:
            print("Invalid choice.")

def show_desc(sha):
    desc = run_out(["git", "log", "-1", "--format=%B", sha])
    print(desc if desc else "(No description)")
    print()

def copy_sha(sha):
    full = run_out(["git", "rev-parse", sha])
    clip(full)
    print(f"SHA copied to clipboard: {full}")

def create_tag(sha):
    tag_name = input("Enter tag name: ").strip()
    if not tag_name:
        print("Tag name cannot be empty.")
        return
    result = run(["git", "tag", tag_name, sha])
    if result.returncode != 0:
        print("ERROR: Failed to create tag.")
        return
    print(f'Tag "{tag_name}" created.')
    if ask("Push tag to remote?"):
        run(["git", "push", "origin", tag_name])
        print("Tag pushed.")

def copy_tag(sha):
    tag = run_out(["git", "tag", "--points-at", sha])
    if not tag:
        print("No tag found on this commit.")
    else:
        clip(tag)
        print(f"Tag copied to clipboard: {tag}")

def do_create_tag():
    raw = input("Commit to tag (press Enter for HEAD): ").strip()
    target = raw if raw else "HEAD"
    sha = run_out(["git", "rev-parse", "--verify", target])
    if not sha:
        print(f"ERROR: Could not resolve commit '{target}'.")
        return
    short = sha[:7]
    msg = run_out(["git", "log", "--format=%s", "-1", sha])
    print(f"{target} is at: {short} {msg}")
    if not ask(f"Tag this commit?"):
        print("Cancelled.")
        return
    create_tag(sha)

def do_reset(sha):
    print("WARNING: Resetting will move HEAD to this commit.")
    print()
    print(" 1. Soft (keeps your changes staged)")
    print(" 2. Hard (discards changes, and drops the commits after this one)")
    print(" 3. Cancel")
    print()
    choice = input("Choose reset type: ").strip()
    if choice == "3" or choice == "":
        print("Cancelled.")
        return False
    if choice == "1":
        flag = "--soft"
    elif choice == "2":
        flag = "--hard"
        print()
        print("WARNING: Hard reset will discard every uncommitted change, and drop any")
        print("commits after this one. Git's reflog may hold them for a while, but do not rely on it.")
    else:
        print("Invalid choice.")
        return False
    print()
    if not ask(f"Reset to {sha}?"):
        print("Cancelled.")
        return False
    result = run(["git", "reset", flag, sha])
    if result.returncode != 0:
        print("ERROR: Reset failed.")
        return False
    print("Reset complete.")
    return True

# ── Main menu ─────────────────────────────────────────────────────────────────

def menu():
    while True:
        unpushed = unpushed_count()
        unpushed_label = "no upstream set" if unpushed is None else unpushed
        print()
        print("========================")
        print(f"  {TITLE}")
        print("========================")
        print(" 1. Make a commit")
        print(f" 2. Undo last commit (unpushed: {unpushed_label})")
        print(f" 3. Push commits (unpushed: {unpushed_label})")
        print(" 4. Show commit history")
        print(" 5. Create tag manually")
        print(" 6. Exit")
        print("========================")
        choice = input("Choose an option: ").strip()
        print()
        if choice == "1":
            do_commit()
        elif choice == "2":
            do_undo(unpushed)
        elif choice == "3":
            do_push(unpushed)
        elif choice == "4":
            do_history()
        elif choice == "5":
            do_create_tag()
        elif choice == "6":
            sys.exit(0)
        else:
            print("Invalid choice. Please enter 1-6.")

if __name__ == "__main__":
    menu()
