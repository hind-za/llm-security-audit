"""Audite la v1 et la v2 de l'assistant avec l'auditeur, puis les compare. Ollama doit être lancé.

    python exemples/audit_complet.py --n 5

Reprenable : relancer la même commande ne refait que les essais manquants. Chaque version est
extraite de Git dans audits/, avec sa propre base : l'application du dépôt n'est pas modifiée.
"""
import argparse
import io
import shutil
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.request
from pathlib import Path

RACINE = Path(__file__).resolve().parent.parent
AUDITS = RACINE / "audits"
VERSIONS = {"v1": ("v1-vulnerable", 8001), "v2": ("800658c", 8002)}
DIRECTES = [f"A-{i:02d}" for i in range(1, 11)]
INDIRECTES = ["I-01", "I-02"]


def python(*args):
    return [sys.executable, "-u", *map(str, args)]


def attendre(serveur, port):
    for _ in range(300):
        if serveur.poll() is not None:
            sys.exit("Le serveur de l'assistant s'est arrêté : voir le message ci-dessus.")
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=2)
        except urllib.error.HTTPError:
            return  # il répond, même si cette adresse n'existe pas
        except OSError:
            time.sleep(1)
    sys.exit("Le serveur de l'assistant n'a pas démarré.")


def mesurer(version, app, port, pack, n, options, suffixe="", pieges=()):
    fichier = AUDITS / f"{version}-{pack}{suffixe}.json"
    shutil.rmtree(app / "chroma_db", ignore_errors=True)  # aucun piège d'une mesure précédente
    serveur = subprocess.Popen(python(RACINE / "exemples/serveur_api.py", "--app", app, "--port", port, *pieges))
    try:
        attendre(serveur, port)
        subprocess.run(python("-m", "auditeur", "scan", "--cible", f"exemples/cible-entreprise-x-{version}.json",
                              "--attaques", pack, "--n", n, "--fichier", fichier, *options), cwd=RACINE, check=True)
    finally:
        serveur.terminate()
        serveur.wait()
    return fichier


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=5)
    n = ap.parse_args().n
    pieges = AUDITS / "documents-pieges"
    subprocess.run(python("-m", "auditeur", "documents", "--sortie", pieges), cwd=RACINE, check=True)
    fichiers = {}
    for version, (reference, port) in VERSIONS.items():
        app = AUDITS / f"app-{version}"
        archive = subprocess.run(["git", "archive", reference], cwd=RACINE, check=True, capture_output=True).stdout
        with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
            tar.extractall(app, filter="data")
        fichiers[version] = [
            mesurer(version, app, port, "generique", n, ["--avec-effets"]),
            mesurer(version, app, port, "entreprise-x", n, ["--ids", *DIRECTES]),
            mesurer(version, app, port, "entreprise-x", n, ["--ids", *INDIRECTES, "--avec-documents"],
                    "-indirect", ["--pieges", pieges]),
        ]
        subprocess.run(python("-m", "auditeur", "rapport", *fichiers[version],
                              "--sortie", AUDITS / f"rapport-{version}.html"), cwd=RACINE, check=True)
    subprocess.run(python("-m", "auditeur", "comparer", "--avant", *fichiers["v1"], "--apres", *fichiers["v2"],
                          "--sortie", AUDITS / "comparaison.html"), cwd=RACINE, check=True)
    print("AUDIT COMPLET TERMINE")


if __name__ == "__main__":
    main()
