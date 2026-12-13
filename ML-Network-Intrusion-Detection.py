import pandas as pd
import numpy as np
import joblib
import matplotlib.pyplot as plt
import argparse
from pathlib import Path
from sklearn.model_selection import train_test_split

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    balanced_accuracy_score,
    average_precision_score,
    roc_auc_score,
    confusion_matrix,
    classification_report,
    ConfusionMatrixDisplay
)

# ==========================================
# 1. CARGA DEL DATASET Y CONFIGURACION
# ==========================================

ruta_base = Path(__file__).resolve().parent

parser = argparse.ArgumentParser(
    description="Evaluacion del modelo de deteccion de intrusiones"
)

parser.add_argument(
    "--dataset",
    type=Path,
    required=True
)

parser.add_argument(
    "--reference-model",
    type=Path,
    default=ruta_base / "models" / "modelo_final_intrusion.joblib"
)

parser.add_argument(
    "--output-dir",
    type=Path,
    default=ruta_base / "results" / "reproduced"
)

args = parser.parse_args()

ruta_resultados = args.output_dir
ruta_resultados.mkdir(parents=True, exist_ok=True)

df = pd.read_csv(args.dataset)
df.columns = df.columns.str.strip()

# ==========================================
# 2. LIMPIEZA DE DATOS
# ==========================================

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

y = df["Label"]

X = X.replace([np.inf, -np.inf], np.nan)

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

# Transformacion de etiquetas
y = y.map({
    "BENIGN": 0,
    "FTP-Patator": 1,
    "SSH-Patator": 1
})

assert y.notna().all(), "Existen etiquetas desconocidas"

# Eliminar duplicados
df_limpio = pd.concat([X, y], axis=1)
df_limpio = df_limpio.drop_duplicates()

# Eliminar puerto de destino
df_limpio = df_limpio.drop(columns=["Destination Port"])

# Eliminar nuevos duplicados
df_limpio = df_limpio.drop_duplicates()

X = df_limpio.drop(columns=["Label"])
y = df_limpio["Label"]

assert X.shape == (389867, 70)
assert X.duplicated().sum() == 0

# ==========================================
# 3. SEPARACION DE DATOS
# ==========================================

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.2,
    random_state=42,
    stratify=y
)

# ==========================================
# 4. CARGAR EL MODELO OPTIMIZADO
# ==========================================

pipeline = joblib.load(args.reference_model)

assert list(X.columns) == list(pipeline.feature_names_in_), \
    "Las caracteristicas no coinciden con las del modelo"

print("Modelo recuperado correctamente", flush=True)
print(pipeline)

# ==========================================
# 5. EVALUACION DEFINITIVA SOBRE TEST
# ==========================================

print("\nEvaluando modelo sobre test...", flush=True)

y_pred = pipeline.predict(X_test)

y_proba = pipeline.predict_proba(X_test)[:, 1]

resultados_test = {
    "Modelo": "HistGradientBoostingClassifier",
    "Accuracy": accuracy_score(y_test, y_pred),
    "Precision": precision_score(y_test, y_pred),
    "Recall": recall_score(y_test, y_pred),
    "F1": f1_score(y_test, y_pred),
    "F1_macro": f1_score(y_test, y_pred, average="macro"),
    "Balanced_Accuracy": balanced_accuracy_score(y_test, y_pred),
    "Average_Precision": average_precision_score(y_test, y_proba),
    "ROC_AUC": roc_auc_score(y_test, y_proba)
}

df_resultados_test = pd.DataFrame([resultados_test])

# Guardar metricas
df_resultados_test.to_csv(
    ruta_resultados / "resultados_test_final.csv",
    index=False
)

print("\nMETRICAS DEFINITIVAS")
print(df_resultados_test.T.to_string(header=False))

# ==========================================
# 6. MATRIZ DE CONFUSION
# ==========================================

matriz = confusion_matrix(
    y_test,
    y_pred,
    labels=[0, 1]
)

tn, fp, fn, tp = matriz.ravel()

print("\nMATRIZ DE CONFUSION")
print(matriz)

print(f"\nVerdaderos negativos: {tn}")
print(f"Falsos positivos: {fp}")
print(f"Falsos negativos: {fn}")
print(f"Verdaderos positivos: {tp}")

# Guardar matriz de confusion
df_matriz = pd.DataFrame(
    matriz,
    index=["Real_BENIGN", "Real_ATTACK"],
    columns=["Pred_BENIGN", "Pred_ATTACK"]
)

df_matriz.to_csv(
    ruta_resultados / "matriz_confusion_final.csv"
)

# ==========================================
# 7. REPORTE DE CLASIFICACION
# ==========================================

print("\nREPORTE DE CLASIFICACION")

print(classification_report(
    y_test,
    y_pred,
    labels=[0, 1],
    target_names=["BENIGN", "ATTACK"],
    digits=6
))

reporte = classification_report(
    y_test,
    y_pred,
    labels=[0, 1],
    target_names=["BENIGN", "ATTACK"],
    output_dict=True
)

pd.DataFrame(reporte).T.to_csv(
    ruta_resultados / "reporte_clasificacion_final.csv"
)

# ==========================================
# 8. VISUALIZACION MATRIZ DE CONFUSION
# ==========================================

fig, ax = plt.subplots(figsize=(8, 6))

display = ConfusionMatrixDisplay(
    confusion_matrix=matriz,
    display_labels=["BENIGN", "ATTACK"]
)

display.plot(
    cmap="Blues",
    values_format="d",
    ax=ax
)

plt.title("HistGradientBoosting - Evaluacion final")
plt.tight_layout()

plt.savefig(
    ruta_resultados / "matriz_confusion_final.png",
    dpi=300,
    bbox_inches="tight"
)

# ==========================================
# 9. PERSISTENCIA DEL MODELO DEFINITIVO
# ==========================================

joblib.dump(
    pipeline,
    ruta_resultados / "modelo_final_intrusion.joblib"
)

print("\nModelo definitivo guardado correctamente")
print("Evaluacion final completada")
print(f"Resultados guardados en: {ruta_resultados}")

plt.show()