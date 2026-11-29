#!/usr/bin/env python3
"""Print the Homebrew cask for ioLite Browser of one release.

    python3 packaging/homebrew/render_browser_cask.py 0.8.0 SHA256SUMS > iolite-browser.rb

The release workflow runs this, when the release carries the browser, and
pushes the result to the tap (CrimsonWorks-Inc/homebrew-tap, as
Casks/iolite-browser.rb) with the formula and the companion's cask. It
depends on the agent-vault formula, since the browser runs only through the
vault's proxy, and on Apple Silicon: the browser is the Mac_Arm Chromium
build.
"""
import sys

REPO = "CrimsonWorks-Inc/agent-vault"


def main() -> None:
    version, sums_path = sys.argv[1], sys.argv[2]
    sums = {}
    for line in open(sums_path):
        digest, name = line.split()
        sums[name.lstrip("*")] = digest
    name = f"iolite-browser-{version}.dmg"
    if name not in sums:
        sys.exit(f"SHA256SUMS has no {name}")
    print(f'''cask "iolite-browser" do
  version "{version}"
  sha256 "{sums[name]}"

  url "https://github.com/{REPO}/releases/download/v#{{version}}/iolite-browser-#{{version}}.dmg"
  name "ioLite Browser"
  desc "Chromium that browses only through agent-vault, with ioLite Guardian built in"
  homepage "https://github.com/{REPO}/blob/main/docs/iolite-browser.md"

  depends_on arch: :arm64
  depends_on macos: ">= :ventura"
  depends_on formula: "crimsonworks-inc/tap/agent-vault"

  app "ioLite Browser.app"

  zap trash: [
    "~/Library/Application Support/ioLite Browser",
    "~/Library/Preferences/com.iolitelabs.agentvault.browser.plist",
  ]

  caveats <<~EOS
    ioLite Browser runs only through agent-vault: it opens once the vault's
    daemon is running (`agent-vault setup`, if it is not set up yet).

    The app is not notarized yet, so macOS will not open this copy. Replace
    it with a checked copy that opens (after each upgrade, too):

      agent-vault browser install

    Upgrading later, the browser and the vault together (quit the browser
    first; an upgrade never quits it):

      brew upgrade && agent-vault upgrade && agent-vault browser upgrade
  EOS
end''')


if __name__ == "__main__":
    main()
