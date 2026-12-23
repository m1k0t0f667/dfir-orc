# Journaux de test

Les fichiers `*.journal.gz` sont de vrais fichiers journal, écrits par systemd
257 (Debian 13) à partir de vingt-deux entrées fictives (adresses de documentation,
noms en `.example`). Ils couvrent les variantes du format : disposition
compacte ou non, compression zstd, LZ4, XZ ou aucune.

Pour les refaire :

```sh
python3 genexport.py > export.bin
docker run --rm -v "$PWD":/w debian:13 /w/make.sh   # écrit out/*.journal.gz
```

`make.sh` écrit aussi, pour chaque fichier, ce que `journalctl -o json` y lit :
c'est la référence à laquelle comparer le lecteur.
