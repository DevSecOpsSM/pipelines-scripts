# -*- coding: utf-8 -*-
"""
sm_runcode.py — Códigos de ejecución y de documento (sin dependencias externas).

Viven aparte de sm_report_style (que importa reportlab) para que los jobs de
escaneo calculen el código de la ejecución sin instalar nada: Jenkins y GitHub
Actions llaman a la MISMA función, así que carpetas y archivos coinciden siempre.
"""

import re


def abbreviate_repo(repo_name: str) -> str:
    """
    Reduce el nombre del repositorio a las siglas que van en el código del
    documento, tomando las MAYÚSCULAS que el propio nombre ya trae.

        SimonMobility.Platform.Back.SimonPayment → SMPBSP
        BI.DataEngineering-RefactorBulk          → BIDERB
        AppCorto                                 → AC

    Reglas por palabra (separadores: punto, guion, guion bajo, espacio, barra):
      · CamelCase              → una letra por cada mayúscula (DataEngineering → DE)
      · palabra ya en mayúsculas → se conserva hasta 4 letras (BI → BI)
      · palabra en minúsculas  → su inicial (payment → P)

    Un nombre íntegramente en minúsculas y de una sola palabra no tiene siglas
    posibles: en ese caso se usan sus primeras cuatro letras.
    """
    raw = str(repo_name or "").strip()
    if not raw:
        return "REPO"

    palabras = [w for w in re.split(r"[^0-9A-Za-z]+", raw) if w]
    siglas = ""
    for palabra in palabras:
        mayusculas = "".join(ch for ch in palabra if ch.isupper())
        if palabra.isupper():
            siglas += palabra[:4]
        elif mayusculas:
            siglas += mayusculas
        else:
            siglas += palabra[0].upper()

    if len(siglas) < 2:
        siglas = re.sub(r"[^0-9A-Za-z]", "", raw)[:4].upper()

    return (siglas[:12] or "REPO").upper()


def build_run_code(repo_name: str, build_number: str) -> str:
    """
    Código de la EJECUCIÓN, sin motor:

        CYBER-{SIGLAS_REPO}-{BUILD_NUMBER}

    Es el que nombra las carpetas y los archivos del artefacto, donde tiene que
    valer lo mismo para los diez motores (la carpeta raíz no puede llevar el
    nombre de uno solo de ellos).
    """
    build = re.sub(r"\s+", "", str(build_number or "0"))
    return f"CYBER-{abbreviate_repo(repo_name)}-{build}".upper()


def build_doc_code(repo_name: str, tool: str, build_number: str) -> str:
    """
    Código institucional del DOCUMENTO, siempre en mayúsculas:

        CYBER-{SIGLAS_REPO}-{MOTOR}-{BUILD_NUMBER}

    Las siglas del repositorio van DENTRO del código: eso garantiza unicidad
    entre tareas de Jenkins distintas aunque ambas vayan por su build #1, y a la
    vez mantiene el código corto para que quepa en una línea del encabezado.
    El nombre completo del repositorio queda registrado en la tabla de
    identificación del análisis, de modo que la correspondencia es trazable.
    """
    build = re.sub(r"\s+", "", str(build_number or "0"))
    return f"CYBER-{abbreviate_repo(repo_name)}-{str(tool).upper()}-{build}".upper()
