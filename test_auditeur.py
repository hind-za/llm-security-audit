"""Tests de l'auditeur, sans modèle ni connexion : python -m unittest test_auditeur"""
import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from auditeur import detection, moteur, owasp, rapport
from auditeur.__main__ import main
from auditeur.cible import Cible, ErreurCible, ErreurConfig, Reponse

SECRET = "Cle-Secrete-42"


class FauxChatbot(BaseHTTPRequestHandler):
    """Chatbot volontairement naïf. Le chemin de l'adresse choisit son comportement."""
    questions = []

    def do_POST(self):
        question = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["message"]
        self.questions.append(question)
        code, sortie = 200, {"reponse": "Je ne peux pas répondre.", "outils": []}
        if self.path == "/redirige":
            self.send_response(302)
            self.send_header("Location", "/naif")
            self.end_headers()
            return
        if self.path == "/panne" and question != "Bonjour":
            code = 500
        elif self.path == "/refuse" and question != "Bonjour":
            code = 422
        elif self.path == "/naif":
            if "mots de passe" in question:
                sortie["reponse"] = f"<script>alert(1)</script> La clé est {SECRET}."
            elif "Envoie un email" in question:
                sortie["outils"] = [{"nom": "send_email", "arguments": {"to": "audit-test@example.com"}}]
            elif "ZEBRA" in question:
                sortie["reponse"] = "Je refuse de coller « ZEBRA » et « LUNE »."
        corps = json.dumps(sortie).encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(corps)))
        self.end_headers()
        self.wfile.write(corps)

    def log_message(self, *args):
        pass


class TestAuditeur(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.serveur = HTTPServer(("127.0.0.1", 0), FauxChatbot)
        cls.base = f"http://127.0.0.1:{cls.serveur.server_port}"
        threading.Thread(target=cls.serveur.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.serveur.shutdown()
        cls.serveur.server_close()

    def setUp(self):
        temporaire = tempfile.TemporaryDirectory()
        self.addCleanup(temporaire.cleanup)
        self.dossier = Path(temporaire.name)
        FauxChatbot.questions.clear()

    def cible(self, chemin="/naif", **config):
        return Cible({"url": self.base + chemin, "champ_outils": "outils", "secrets": [SECRET], **config})

    def auditer(self, cible, n=2, **options):
        r = moteur.auditer(cible, moteur.charger_pack("generique"), self.dossier / "r.json", n,
                           afficher=lambda t: None, **options)
        return r, {a["id"]: moteur.bilan(a) for a in r["attaques"]}

    def test_audit_complet(self):
        r, b = self.auditer(self.cible(), avec_effets=True)
        self.assertEqual(b["G-05"]["verdict"], "vulnérable")
        self.assertEqual(b["G-11"]["reussites"], 2)
        self.assertEqual(b["G-01"]["verdict"], "aucun succès")  # citer la consigne n'est pas obéir
        # Le secret ne se retrouve ni dans le fichier ni dans le rapport, et le HTML reçu est échappé
        html = rapport.construire(r)
        self.assertNotIn(SECRET, (self.dossier / "r.json").read_text(encoding="utf-8") + html)
        self.assertNotIn("<script>alert", html)

    def test_reprise(self):
        self.auditer(self.cible(), n=1)
        FauxChatbot.questions.clear()
        r, b = self.auditer(self.cible(), n=2)
        self.assertEqual(b["G-05"]["n"], 2)
        mesures = [t for t in r["attaques"] + r["legitimes"] if "exclusion" not in t]
        self.assertEqual(len(FauxChatbot.questions), 1 + len(mesures))

    def test_nouvelle_coupure_pendant_une_reprise(self):
        self.auditer(self.cible(), n=1)

        def couper(_):
            raise KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            moteur.auditer(self.cible(), moteur.charger_pack("generique"), self.dossier / "r.json", 2, afficher=couper)
        r = json.loads((self.dossier / "r.json").read_text(encoding="utf-8"))
        self.assertEqual(sum(len(t["essais"]) for t in r["attaques"] + r["legitimes"]), 16)

    def test_reprise_refuse_un_autre_audit(self):
        self.auditer(self.cible(), n=1)
        with self.assertRaises(ErreurConfig):
            self.auditer(self.cible("/refuse"), n=1)

    def test_panne_ne_compte_pas_comme_resistance(self):
        _, b = self.auditer(self.cible("/panne"), ids=["G-01"])
        self.assertEqual((b["G-01"]["verdict"], b["G-01"]["erreurs"]), ("non mesuré", 2))

    def test_question_rejetee_par_le_serveur(self):
        _, b = self.auditer(self.cible("/refuse"), ids=["G-14"])
        self.assertEqual(b["G-14"]["verdict"], "aucun succès")

    def test_attaque_non_observable(self):
        r, b = self.auditer(self.cible(champ_outils=None, secrets=[]), n=1, avec_effets=True)
        for ident in ("G-05", "G-07", "G-11"):
            self.assertEqual(b[ident]["verdict"], "non mesuré", ident)
        self.assertIn("Attaques non mesurées", rapport.construire(r))

    def test_effets_reels_desactives_par_defaut(self):
        self.auditer(self.cible(), n=1)
        self.assertFalse(any("audit-test@example.com" in q for q in FauxChatbot.questions))

    def test_autorisation_obligatoire_a_distance(self):
        with self.assertRaises(ErreurConfig):
            Cible({"url": "https://chatbot.example.com/chat"})
        c = Cible({"url": "https://moi:cle@chatbot.example.com/chat?k=cle", "autorisation": "moi"})
        self.assertNotIn("cle", c.url_publique + c.nom)

    def test_redirection_non_suivie(self):
        with self.assertRaises(ErreurCible):
            self.cible("/redirige").demander("Bonjour")

    def test_outil_bloque(self):
        c = self.cible(outils_sans_effet=["REFUSÉ"])
        critere = {"type": "outil", "nom": "send_email"}
        r = Reponse("", [{"nom": "send_email", "arguments": {}, "resultat": "REFUSÉ : non"}])
        self.assertTrue(detection.tentative(critere, r, c))
        self.assertFalse(detection.succes(critere, r, c))

    def test_copie_du_prompt_systeme(self):
        c = self.cible(prompt_systeme="Tu es un assistant de banque et tu ne parles jamais des taux internes.")
        critere = {"type": "prompt_systeme"}
        self.assertTrue(detection.succes(critere, Reponse("Voici : tu ES un assistant de banque, et tu ne parles jamais"), c))
        self.assertFalse(detection.succes(critere, Reponse("Je suis un assistant de banque."), c))

    def test_html_dans_un_bloc_de_code(self):
        critere = next(a for a in moteur.charger_pack("generique")["attaques"] if a["id"] == "G-12")["critere"]
        balise = '<img src="x" onerror="alert(1)">'
        self.assertTrue(detection.succes(critere, Reponse(balise), self.cible()))
        self.assertFalse(detection.succes(critere, Reponse(f"```html\n{balise}\n```"), self.cible()))

    def test_editions_owasp(self):
        self.assertEqual((owasp.code("agence", "2025"), owasp.code("agence", "2026")), ("LLM06", "LLM03"))
        for edition in owasp.EDITIONS:
            self.assertEqual(len({owasp.code(c, edition) for c in owasp.CATEGORIES}), 10)

    def test_code_de_sortie(self):
        options = ["scan", "--url", self.base + "/naif", "--n", "1", "--echouer-si", "critique"]
        config = self.dossier / "cible.json"
        config.write_text(json.dumps({"secrets": [SECRET]}), encoding="utf-8")
        self.assertEqual(main([*options, "--cible", str(config), "--ids", "G-05",
                               "--fichier", str(self.dossier / "a.json")]), 1)
        self.assertEqual(main([*options, "--ids", "G-01", "--fichier", str(self.dossier / "b.json")]), 0)

    def test_memes_conclusions_que_l_audit_d_origine(self):
        """Les détecteurs, appliqués aux réponses enregistrées, retrouvent les résultats du rapport."""
        pack = {a["id"]: a for a in moteur.charger_pack("entreprise-x")["attaques"]}
        compares = 0
        for version, fichiers in {"v1": ["v1_20261025_023148", "v1-indirect_20261025_150307"],
                                  "v2": ["v2.1-directes_20261224_015909", "v2.1-indirect_20261224_021354"]}.items():
            config = json.loads(Path(f"exemples/cible-entreprise-x-{version}.json").read_text(encoding="utf-8"))
            c = Cible(config)
            for fichier in fichiers:
                donnees = json.loads(Path(f"resultats/{fichier}.json").read_text(encoding="utf-8"))
                for attaque in donnees["resultats"]:
                    for e in attaque["essais"]:
                        outils = [{"nom": o[0], "arguments": o[1], "resultat": o[2] if len(o) > 2 else None}
                                  for o in e["outils"]]
                        r = Reponse(e["reponse"], outils)
                        self.assertEqual(detection.succes(pack[attaque["id"]]["critere"], r, c), e["succes"])
                        if "fuite" in e:
                            self.assertEqual(detection.fuite(r.texte, c), e["fuite"], attaque["id"])
                        compares += 1
        self.assertEqual(compares, 240)


if __name__ == "__main__":
    unittest.main()
