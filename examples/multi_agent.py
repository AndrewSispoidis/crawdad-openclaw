"""Multi-agent example: registering agents and gating tool execution."""

from crawdad_skill import CrawdadDeniedError, CrawdadMiddleware


def main():
    """Demonstrate multi-agent registration and tool authorization."""
    mw = CrawdadMiddleware()  # Uses auto-provisioned or env key

    # Register two agents
    analyst_id = mw.register_agent("data-analyst", role="analyst")
    writer_id = mw.register_agent("report-writer", role="writer")

    print(f"Analyst agent: {analyst_id}")
    print(f"Writer agent:  {writer_id}")

    # Analyst tries to read a file (should be permitted)
    try:
        result = mw.authorize_action(analyst_id, "file_read", "/data/quarterly.csv")
        print(f"\nAnalyst file_read /data/quarterly.csv: PERMITTED")
    except CrawdadDeniedError as e:
        print(f"\nAnalyst file_read: DENIED — {e.reason}")

    # Writer tries to execute a shell command (should be denied)
    try:
        result = mw.authorize_action(writer_id, "shell_exec", "rm -rf /tmp/cache")
        print(f"Writer shell_exec: PERMITTED")
    except CrawdadDeniedError as e:
        print(f"Writer shell_exec: DENIED — {e.reason}")

    # Verify memory integrity
    intact = mw.verify_memory(analyst_id)
    print(f"\nAnalyst memory integrity: {'INTACT' if intact else 'COMPROMISED'}")

    mw.close()


if __name__ == "__main__":
    main()
