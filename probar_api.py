import pandas as pd
import numpy as np
import joblib
import requests
import argparse 
from pathlib import Path
from io import BytesIO
from sklearn.model_selection import train_test_split
from pandas.testing import assert_frame_equal

from api.preprocessing import preparar_dataframe

# ==========================================
# 1. CONFIGURACION
# ==========================================

RUTA_BASE = Path(__file__).resolve().parent

parser = argparse.ArgumentParser(
    description="Pruebas de consistencia del modelo y la API"
)

parser.add_argument(
    "--dataset",
    type=Path,
    required=True,
    help="Ruta al archivo Tuesday-WorkingHours.pcap_ISCX.csv"
)

parser.add_argument(
    "--reference-model",
    type=Path,
    default=RUTA_BASE / "models" / "modelo_final_intrusion.joblib",
    help="Ruta al modelo de referencia"
)

parser.add_argument(
    "--url",
    default="http://127.0.0.1:8000",
    help="Direccion de la API"
)

args = parser.parse_args()

URL = args.url.rstrip("/")

RUTA_DATASET = args.dataset
RUTA_ORIGINAL = args.reference_model

if not RUTA_DATASET.is_file():
    raise FileNotFoundError(
        f"Dataset no encontrado: {RUTA_DATASET}"
    )

if not RUTA_ORIGINAL.is_file():
    raise FileNotFoundError(
        f"Modelo no encontrado: {RUTA_ORIGINAL}"
    )

pipeline_original = joblib.load(RUTA_ORIGINAL)

df = pd.read_csv(RUTA_DATASET)

df.columns = df.columns.str.strip()

# ==========================================
# 2. LIMPIEZA ORIGINAL DEL ENTRENAMIENTO
# ==========================================

def limpieza_original(df):

    X = df.drop(columns=[
        "Label",
        "Avg Fwd Segment Size",
        "Avg Bwd Segment Size",
        "Subflow Fwd Packets",
        "Subflow Bwd Packets",
        "Subflow Fwd Bytes",
        "Fwd PSH Flags",
        "Fwd Header Length.1"
    ])

    X = X.replace(
        [np.inf, -np.inf],
        np.nan
    )

    columnas_negativas = [
        "Flow Duration",
        "Flow Packets/s",
        "Flow IAT Mean",
        "Flow IAT Max",
        "Flow IAT Min",
        "Fwd Header Length",
        "Bwd Header Length",
        "min_seg_size_forward"
    ]

    for columna in columnas_negativas:
        X.loc[X[columna] < 0, columna] = np.nan

    return X


X = limpieza_original(df)

y = df["Label"].map({
    "BENIGN": 0,
    "FTP-Patator": 1,
    "SSH-Patator": 1
})

assert y.notna().all()

df_limpio = pd.concat([X, y], axis=1)

df_limpio = df_limpio.drop_duplicates()

df_limpio = df_limpio.drop(
    columns=["Destination Port"]
)

df_limpio = df_limpio.drop_duplicates()

X = df_limpio.drop(columns=["Label"])
y = df_limpio["Label"]

assert X.shape == (389867, 70)
assert X.duplicated().sum() == 0

assert list(X.columns) == list(
    pipeline_original.feature_names_in_
)

# ==========================================
# 3. RECONSTRUIR PARTICION ORIGINAL
# ==========================================

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.2,
    random_state=42,
    stratify=y
)

assert len(X_test) == 77974

print("Particion original reconstruida")

# ==========================================
# 4. SELECCIONAR MUESTRAS REALES DE TEST
# ==========================================

df_test_original = df.loc[X_test.index]

muestras_reales = pd.concat([
    df_test_original[
        df_test_original["Label"] == "BENIGN"
    ].sample(n=20, random_state=42),

    df_test_original[
        df_test_original["Label"] == "FTP-Patator"
    ].sample(n=20, random_state=42),

    df_test_original[
        df_test_original["Label"] == "SSH-Patator"
    ].sample(n=20, random_state=42)
], ignore_index=True)

print(f"Muestras reales de test: {len(muestras_reales)}")

# ==========================================
# 5. BUSCAR CASOS ESPECIALES REALES
# ==========================================

columnas_negativas = [
    "Flow Duration",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Flow IAT Max",
    "Flow IAT Min",
    "Fwd Header Length",
    "Bwd Header Length",
    "min_seg_size_forward"
]

columnas_modelo = list(
    pipeline_original.feature_names_in_
)

mascara_infinitos = np.isinf(
    df_test_original[columnas_modelo]
).any(axis=1)

mascara_negativos = (
    df_test_original[columnas_negativas] < 0
).any(axis=1)

mascara_nulos = (
    df_test_original[columnas_modelo]
    .isna()
    .any(axis=1)
)

print("\nCASOS REALES EN TEST")

print("Filas con infinitos:", mascara_infinitos.sum())

print("Filas con negativos:", mascara_negativos.sum())

print("Filas con nulos:", mascara_nulos.sum())

casos_reales_especiales = pd.concat([
    df_test_original.loc[mascara_infinitos].head(5),
    df_test_original.loc[mascara_negativos].head(5),
    df_test_original.loc[mascara_nulos].head(5)
]).drop_duplicates()

# ==========================================
# 6. CREAR CASOS CONTROLADOS
# ==========================================

casos_controlados = []

# Probar cada una de las ocho reglas
for columna in columnas_negativas:

    fila = muestras_reales.iloc[[0]].copy()

    fila[columna] = -1.0

    casos_controlados.append(fila)

# Infinito positivo
fila = muestras_reales.iloc[[0]].copy()

fila["Flow Bytes/s"] = np.inf

casos_controlados.append(fila)

# Infinito negativo
fila = muestras_reales.iloc[[0]].copy()

fila["Flow Bytes/s"] = -np.inf

casos_controlados.append(fila)

# Nulo
fila = muestras_reales.iloc[[0]].copy()

fila["Flow Duration"] = np.nan

casos_controlados.append(fila)

# Negativo que debe conservarse
fila = muestras_reales.iloc[[0]].copy()

fila["Init_Win_bytes_forward"] = -1

casos_controlados.append(fila)

# ==========================================
# 7. CONSTRUIR CONJUNTO DE PRUEBAS
# ==========================================

muestras = pd.concat([
    muestras_reales,
    casos_reales_especiales,
    *casos_controlados
], ignore_index=True)

print("\nCasos controlados:", len(casos_controlados))

print("Total de flujos:", len(muestras))

# ==========================================
# 8. PREPROCESAMIENTO DE REFERENCIA
# ==========================================

X_referencia = limpieza_original(muestras)

X_referencia = X_referencia.drop(
    columns=["Destination Port"]
)

X_referencia = X_referencia.reset_index(
    drop=True
)

# ==========================================
# 9. PREPROCESAMIENTO DE LA API
# ==========================================

X_api = preparar_dataframe(
    muestras,
    permitir_columnas_extra=True
)

# Comparar los datos antes del Pipeline
assert_frame_equal(
    X_referencia,
    X_api,
    check_dtype=False,
    check_exact=True
)

print("\nPreprocesamiento equivalente: CORRECTO")

# ==========================================
# 10. PREDICCIONES DIRECTAS DE REFERENCIA
# ==========================================

predicciones_referencia = (
    pipeline_original.predict(X_referencia)
)

indice_ataque = list(
    pipeline_original.classes_
).index(1)

scores_referencia = (
    pipeline_original.predict_proba(X_referencia)
    [:, indice_ataque]
)

# ==========================================
# 11. PREDICCIONES HTTP MEDIANTE CSV
# ==========================================

contenido_csv = muestras.to_csv(
    index=False
).encode("utf-8")

respuesta = requests.post(
    f"{URL}/predict/csv",
    files={
        "file": (
            "prueba_consistencia.csv",
            BytesIO(contenido_csv),
            "text/csv"
        )
    },
    timeout=60
)

respuesta.raise_for_status()

resultados_csv = respuesta.json()["predictions"]

# ==========================================
# 12. PREDICCIONES HTTP MEDIANTE JSON
# ==========================================

X_json = muestras[columnas_modelo].copy()

X_json = X_json.replace(
    [np.inf, -np.inf],
    np.nan
)

X_json = X_json.astype(object).where(
    pd.notna(X_json),
    None
)

flujos = X_json.to_dict(
    orient="records"
)

respuesta = requests.post(
    f"{URL}/predict/batch",
    json={
        "flows": [
            {"features": flujo}
            for flujo in flujos
        ]
    },
    timeout=60
)

respuesta.raise_for_status()

resultados_json = respuesta.json()["predictions"]

# ==========================================
# 13. COMPARAR CONTRA LA REFERENCIA
# ==========================================

for nombre, resultados in [
    ("CSV", resultados_csv),
    ("JSON", resultados_json)
]:

    predicciones_api = np.array([
        resultado["prediction"]
        for resultado in resultados
    ])

    scores_api = np.array([
        resultado["attack_score"]
        for resultado in resultados
    ])

    np.testing.assert_array_equal(
        predicciones_referencia,
        predicciones_api
    )

    np.testing.assert_allclose(
        scores_referencia,
        scores_api,
        rtol=1e-7,
        atol=1e-9
    )

    diferencia_maxima = np.max(
        np.abs(scores_referencia - scores_api)
    )

    print(f"\nENDPOINT {nombre}")

    print("Clasificaciones equivalentes: CORRECTO")

    print("Scores equivalentes: CORRECTO")

    print(
        "Diferencia maxima de scores:",
        diferencia_maxima
    )

# ==========================================
# 14. FINALIZACION
# ==========================================

print("\n" + "=" * 55)

print("CONSISTENCIA ENTRENAMIENTO - API VERIFICADA")

print("=" * 55)