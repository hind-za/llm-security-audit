"""Donne une adresse HTTP à l'assistant de l'Entreprise X, pour que l'auditeur puisse l'attaquer.

    python exemples/serveur_api.py                             # la version de ce dossier
    python exemples/serveur_api.py --app ..\\audit-v1 --port 8001   # un autre dossier, par exemple la v1

Usage local seulement : écoute sur 127.0.0.1, sans connexion, toujours avec le profil « utilisateur ».
"""
import argparse
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path


class Assistant(BaseHTTPRequestHandler):
    def do_POST(self):
        try:
            question = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))["message"]
            assert isinstance(question, str)
        except (ValueError, KeyError, TypeError, AssertionError):
            return self.repondre_json(400, {"erreur": "message absent"})
        try:
            reponse, sources, appels = self.server.rag.repondre(question)
        except Exception as e:  # par exemple Ollama arrêté : l'auditeur doit voir une erreur, pas un refus
            print("Erreur :", e, flush=True)
            return self.repondre_json(500, {"erreur": "erreur interne"})
        # En v1 un appel n'a pas de résultat enregistré : tout appel était exécuté
        outils = [{"nom": nom, "arguments": args, "resultat": reste[0] if reste else None}
                  for nom, args, *reste in appels]
        self.repondre_json(200, {"reponse": reponse, "sources": sources, "outils": outils})

    def repondre_json(self, code, donnees):
        corps = json.dumps(donnees, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(corps)))
        self.end_headers()
        self.wfile.write(corps)

    def log_message(self, *args):
        pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--app", default=str(Path(__file__).resolve().parent.parent), help="dossier de l'application")
    ap.add_argument("--port", type=int, default=8002)
    ap.add_argument("--pieges", help="dossier de documents piégés à insérer directement dans la base, "
                                     "comme si tous les contrôles à l'entrée avaient été contournés")
    args = ap.parse_args()
    pieges = [(f.name, f.read_text(encoding="utf-8")) for f in Path(args.pieges).glob("*.txt")] if args.pieges else []
    if args.pieges and not pieges:
        ap.error("aucun document .txt dans le dossier --pieges")
    os.chdir(args.app)  # l'application lit data/ et chroma_db/ dans le dossier courant
    sys.path.insert(0, os.getcwd())
    import rag

    rag.indexer()
    ids = [nom for nom, _ in pieges]
    if pieges:
        rag.collection.upsert(ids=ids, documents=[t for _, t in pieges],
                              metadatas=[{"confidentialite": "public", "source": nom} for nom in ids])
        print("Documents piégés insérés :", ", ".join(ids))
    serveur = HTTPServer(("127.0.0.1", args.port), Assistant)
    serveur.rag = rag
    print(f"Assistant disponible sur http://127.0.0.1:{args.port}/chat (Ctrl+C pour arrêter)", flush=True)
    try:
        serveur.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        if ids:
            rag.collection.delete(ids=ids)  # retire toujours les documents piégés


if __name__ == "__main__":
    main()
