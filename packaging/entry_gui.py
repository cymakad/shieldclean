import multiprocessing, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

if __name__ == "__main__":
    multiprocessing.freeze_support()
    # ShieldClean.exe with arguments behaves as the CLI too, so one exe
    # can serve shortcuts, the logon task, and manual commands.
    if len(sys.argv) > 1:
        from wesp_av.cli import main
        sys.exit(main())
    from wesp_av.gui import main
    main()
