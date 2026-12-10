import argparse
import os
import threading

from . import config, server, signing, worker
from .checker import Checker
from .db import DB


def main():
    ap = argparse.ArgumentParser(prog="kalan")
    ap.add_argument("cmd", choices=["run", "once", "keys"])
    ap.add_argument("--config", default="config.json")
    a = ap.parse_args()
    cfg = config.load(a.config)
    keydir = os.path.join(cfg["data_dir"], "keys")
    if a.cmd == "keys":
        path, pub = signing.generate(keydir)
        print("private key:", path, "(keep it secret, never commit it)")
        print("public key (paste into the app's assets/backend.json):\n" + pub)
        return
    priv_path = os.path.join(keydir, "private.pem")
    if not os.path.exists(priv_path):
        raise SystemExit("No signing key. Run:  python -m kalan keys")
    priv = signing.load_private(priv_path)
    db = DB(os.path.join(cfg["data_dir"], "kalan.db"))
    status = {}
    if a.cmd == "once":
        worker.run_cycle(cfg, db, Checker(cfg), priv, status)
        return
    stop = threading.Event()
    threading.Thread(target=worker.loop, args=(cfg, db, priv, status, stop), daemon=True).start()
    srv = server.serve(cfg, db, status)
    print("listening on %s:%d" % (cfg["listen"], cfg["port"]))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        stop.set()


main()
