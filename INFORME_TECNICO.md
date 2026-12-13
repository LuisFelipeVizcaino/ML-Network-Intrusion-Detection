# ML-Network-Intrusion-Detection

## Informe técnico: detección de intrusiones de red mediante Machine Learning clásico

**Autor:** Luis Felipe Vizcaíno  
**Proyecto:** Proyecto personal e independiente de Machine Learning aplicado a la ciberseguridad  
**Fecha:** diciembre de 2026  
**Estado:** entrenamiento, evaluación experimental, API REST y despliegue local mediante Docker validados. Dashboard pendiente.

---

## Índice

1. [Resumen ejecutivo](#1-resumen-ejecutivo)
2. [Introducción y objetivos](#2-introducción-y-objetivos)
3. [Dataset y entorno tecnológico](#3-dataset-y-entorno-tecnológico)
4. [Análisis exploratorio de datos](#4-análisis-exploratorio-de-datos)
5. [Limpieza y preparación](#5-limpieza-y-preparación)
6. [Diseño experimental y preprocesamiento](#6-diseño-experimental-y-preprocesamiento)
7. [Baseline y comparación inicial](#7-baseline-y-comparación-inicial)
8. [Optimización de hiperparámetros](#8-optimización-de-hiperparámetros)
9. [Selección del modelo definitivo](#9-selección-del-modelo-definitivo)
10. [Interpretabilidad](#10-interpretabilidad)
11. [Evaluación definitiva](#11-evaluación-definitiva)
12. [Persistencia y reproducibilidad](#12-persistencia-y-reproducibilidad)
13. [Dificultades técnicas](#13-dificultades-técnicas)
14. [Limitaciones y amenazas a la validez](#14-limitaciones-y-amenazas-a-la-validez)
15. [Implementación de la API y despliegue](#15-implementación-de-la-api-y-despliegue)
    - [15.8. Pruebas exploratorias de generalización](#158-pruebas-exploratorias-de-generalización-mediante-swagger-ui-13-de-diciembre-de-2026)
16. [Conclusiones](#16-conclusiones)
17. [Referencias](#17-referencias)

---

## 1. Resumen ejecutivo

Se desarrolló un prototipo de clasificación binaria de flujos de red utilizando Machine Learning supervisado y el conjunto de datos CIC-IDS2017, específicamente el archivo correspondiente al martes 4 de julio de 2017. El objetivo fue distinguir tráfico legítimo de tráfico asociado con ataques de fuerza bruta contra servicios FTP y SSH.

El proyecto abarcó el análisis exploratorio, identificación de anomalías en los datos, eliminación de redundancias, tratamiento de valores faltantes, evaluación de posibles atajos de aprendizaje, comparación de algoritmos, validación cruzada estratificada, optimización de hiperparámetros, análisis de importancia de características y evaluación final del modelo seleccionado.

De las 445.909 observaciones originales y 78 predictores se conservaron 389.867 observaciones y 70 predictores. Se compararon Decision Tree, Random Forest e HistGradientBoosting. Se seleccionó `HistGradientBoostingClassifier` por su rendimiento, estabilidad y coste de entrenamiento observado durante la búsqueda.

| Indicador final | Resultado |
|---|---:|
| Flujos evaluados en test | 77.974 |
| Accuracy | 99,9962 % |
| Precision de la clase ataque | 99,8908 % |
| Recall de la clase ataque | 99,9454 % |
| F1 de la clase ataque | 99,9181 % |
| Average Precision | 99,9855 % |
| ROC-AUC | 0,999995 |
| Falsos positivos | 2 |
| Falsos negativos | 1 |

Los resultados reflejan un rendimiento elevado **dentro de la distribución experimental estudiada**. No constituyen evidencia suficiente de que el modelo detecte cualquier intrusión ni de que esté preparado para operar como IDS empresarial. La API REST se implementó y se validó localmente en Windows y Docker/Linux. Las pruebas de paridad de 82 flujos registraron una diferencia máxima de scores de 0,0 en JSON y CSV. Las pruebas exploratorias posteriores mediante Swagger detectaron los seis ataques conocidos de una muestra y no detectaron ninguno de cuatro ataques DoS/DDoS de otra muestra. La validación externa independiente y el dashboard continúan pendientes.

## 2. Introducción y objetivos

Un sistema de detección de intrusiones de red (NIDS) analiza el tráfico para identificar actividad potencialmente maliciosa. En este proyecto se investigó cómo un modelo supervisado puede aprender patrones estadísticos presentes en flujos bidireccionales de red, utilizando información sobre tamaños de paquetes, cabeceras, tiempos de llegada y otras características derivadas del tráfico.

La detección se formula como una clasificación binaria: `BENIGN = 0` y `ATTACK = 1`. La clase positiva reúne los registros FTP-Patator y SSH-Patator; no se pretende distinguir entre ambos ataques ni atribuir una intrusión a un actor determinado.

### 2.1. Objetivo general

Desarrollar, optimizar y evaluar un modelo reproducible de Machine Learning clásico para clasificar flujos de red legítimos y maliciosos dentro del escenario estudiado de CIC-IDS2017.

### 2.2. Objetivos específicos

- Caracterizar la calidad y distribución de los datos, identificando duplicados, infinitos, valores faltantes y redundancias.
- Construir un proceso de preprocesamiento que reduzca el riesgo de fuga de información entre entrenamiento y validación.
- Establecer una referencia mediante un clasificador trivial y comparar tres algoritmos basados en árboles.
- Evaluar el efecto de retirar el puerto de destino como predictor y optimizar los modelos mediante validación cruzada.
- Seleccionar un modelo considerando F1, recall, precision, estabilidad, brecha de rendimiento y coste de entrenamiento.
- Analizar la dependencia del modelo respecto de las características mediante Permutation Importance.
- Evaluar y persistir el Pipeline definitivo, documentando las limitaciones, implementando un servicio de inferencia y validando su ejecución en Docker.

## 3. Dataset y entorno tecnológico

### 3.1. Origen de los datos

Se utilizó `Tuesday-WorkingHours.pcap_ISCX.csv`, perteneciente al conjunto CIC-IDS2017 del Canadian Institute for Cybersecurity, University of New Brunswick. Este archivo contiene estadísticas de flujos de red y sus etiquetas, no los paquetes PCAP originales. La jornada del martes incluye tráfico legítimo y escenarios de fuerza bruta FTP y SSH [1].

- [Página oficial de CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html)
- [Archivo CSV utilizado, disponible en un espejo de Hugging Face](https://huggingface.co/datasets/DarkingRayleigh/CIC-IDS2017/resolve/main/Tuesday-WorkingHours.pcap_ISCX.csv)

Las cifras del informe corresponden al archivo utilizado en el proyecto; otras versiones corregidas o distribuciones del dataset pueden presentar diferencias.

### 3.2. Herramientas

| Tecnología | Utilización |
|---|---|
| Python | Desarrollo de los experimentos y evaluación |
| Pandas | EDA, transformación, deduplicación y exportación CSV |
| NumPy | Identificación y sustitución de valores no finitos |
| Scikit-learn | Pipelines, modelos, validación, optimización e interpretación |
| Matplotlib | Visualización de resultados y matriz de confusión |
| Joblib | Persistencia de modelos y búsquedas |
| Pathlib | Gestión de rutas de archivos |
| VS Code / PowerShell | Edición y ejecución en Windows |
| OneDrive | Transferencia de artefactos entre equipos |

Para las fases históricas de entrenamiento y evaluación se utilizaron dos computadores: un Lenovo IdeaPad y un Lenovo Yoga con 16 GB de RAM. La optimización se completó en el Yoga; los artefactos se recuperaron posteriormente en el IdeaPad para continuar el análisis y la evaluación.

## 4. Análisis exploratorio de datos

### 4.1. Dimensiones y distribución original

El archivo original contenía 445.909 filas y 79 columnas: 78 predictores y una etiqueta (`Label`).

| Etiqueta original | Observaciones |
|---|---:|
| BENIGN | 432.074 |
| FTP-Patator | 7.938 |
| SSH-Patator | 5.897 |
| **Total** | **445.909** |

La distribución ya mostraba un marcado desbalance: 13.835 registros maliciosos frente a 432.074 legítimos, aproximadamente el 3,10 % del total. Por esta razón, accuracy no debía utilizarse como único criterio de selección.

### 4.2. Valores faltantes e infinitos

Durante el EDA se inspeccionaron los valores `NaN`, `+inf` y `-inf`, así como las filas afectadas por ellos. Los registros históricos del análisis inicial indican:

| Hallazgo | Cantidad |
|---|---:|
| Valores nulos iniciales en `Flow Bytes/s` | 201 |
| Infinitos positivos en `Flow Bytes/s` | 63 |
| Infinitos positivos en `Flow Packets/s` | 264 |
| Total de celdas con infinitos positivos | 327 |
| Infinitos negativos | 0 |
| Filas con al menos un infinito | 264 |

Se observó que las 264 filas con infinitos tenían `Flow Duration = 0`. El comportamiento es coherente con el cálculo de tasas por unidad de tiempo cuando la duración del flujo es cero. No implica necesariamente que el flujo sea un ataque: puede estar asociado a la resolución temporal o al procedimiento de extracción de características.

Por tanto, se decidió convertir los valores infinitos en `NaN` y dejar que el imputador ajustado con los datos de entrenamiento resolviera los faltantes. Se evitó eliminar indiscriminadamente todas las filas afectadas.

### 4.3. Valores negativos

La inspección inicial detectó negativos en once columnas. Se distinguieron las cantidades para las cuales un valor negativo resultaba físicamente incoherente de aquellas donde un valor especial podía tener una semántica propia del extractor.

Se sustituyeron por `NaN` los negativos de estas ocho variables:

| Característica | Motivo de revisión |
|---|---|
| `Flow Duration` | Duración negativa |
| `Flow Packets/s` | Tasa negativa de paquetes |
| `Flow IAT Mean` | Tiempo medio entre llegadas negativo |
| `Flow IAT Max` | Tiempo máximo entre llegadas negativo |
| `Flow IAT Min` | Tiempo mínimo entre llegadas negativo |
| `Fwd Header Length` | Longitud de cabeceras negativa |
| `Bwd Header Length` | Longitud de cabeceras negativa |
| `min_seg_size_forward` | Tamaño mínimo de segmento negativo |

Los valores especiales como `-1` de `Init_Win_bytes_forward` e `Init_Win_bytes_backward` no se eliminaron automáticamente, al poder representar información no disponible o un estado especial del extractor. Esta decisión conserva la representación original, aunque requiere confirmar su semántica exacta antes de integrar datos externos.

No se dispone en los registros consolidados de los recuentos exactos de negativos por cada columna ni de la identidad confirmada de todas las columnas restantes con negativos; por ello no se presentan cifras inferidas.

### 4.4. Redundancia de características

Se revisaron las correlaciones y la coincidencia entre variables. Una correlación alta no basta por sí sola para justificar eliminar una característica: se consideró también si representaban información equivalente y si existían diferencias relevantes entre sus valores.

Se eliminaron las siguientes siete columnas:

| Columna eliminada | Justificación |
|---|---|
| `Avg Fwd Segment Size` | Información redundante de longitud media en dirección forward |
| `Avg Bwd Segment Size` | Redundancia aproximada con `Bwd Packet Length Mean` |
| `Subflow Fwd Packets` | Redundancia con el conteo forward de paquetes |
| `Subflow Bwd Packets` | Redundancia con el conteo backward de paquetes |
| `Subflow Fwd Bytes` | Redundancia con información de volumen forward |
| `Fwd PSH Flags` | Redundancia identificada en el archivo estudiado |
| `Fwd Header Length.1` | Duplicación de `Fwd Header Length` |

En el caso de `Avg Bwd Segment Size` y `Bwd Packet Length Mean`, el registro histórico indica siete diferencias numéricas de magnitud máxima aproximada de `1e-6`, por lo que se consideraron prácticamente equivalentes para este análisis. No se dispone de la matriz completa de correlaciones original y no se asignan coeficientes exactos a los pares restantes.

Estas relaciones se evaluaron para este archivo concreto; no deben asumirse idénticas en cualquier versión de CICFlowMeter o en cualquier otra captura.

### 4.5. Duplicados

La primera deduplicación eliminó 24.065 registros completos y dejó 421.844 observaciones. Se incluyó la etiqueta al deduplicar para no descartar silenciosamente ejemplos con características idénticas y etiquetas contradictorias.

Los duplicados pueden provocar que registros equivalentes aparezcan en entrenamiento y test, inflando el rendimiento. Su eliminación reduce ese riesgo, pero no garantiza que flujos muy similares, pertenecientes a una misma sesión o campaña, queden separados.

## 5. Limpieza y preparación

### 5.1. Eliminación de Destination Port

El puerto de destino puede aportar información legítima sobre el servicio contactado, pero en una captura donde las clases maliciosas se concentran en determinados servicios también puede convertirse en un atajo estadístico. El modelo podría identificar el servicio asociado al escenario experimental en lugar de aprender características más generales del tráfico.

Se realizó una comparación exploratoria con HistGradientBoosting manteniendo y retirando `Destination Port`:

| Configuración exploratoria | F1 observado |
|---|---:|
| Con puerto de destino | 0,999863 |
| Sin puerto de destino | 0,998769 |

La diferencia fue de aproximadamente 0,1094 puntos porcentuales. Se optó por retirar la variable porque el desempeño seguía siendo alto y se reducía la dependencia directa de un identificador del servicio. Este experimento pertenece a una partición anterior y no debe compararse como si fuese una evaluación sobre el test final. La retirada del puerto no demuestra por sí sola mayor generalización fuera del dataset.

Tras eliminar la columna, se ejecutó una segunda deduplicación: 39.457 filas estaban involucradas en grupos de duplicados de predictores y se retiraron 31.977 registros adicionales al conservar un representante de cada registro completo. Se comprobó finalmente que no quedaban filas de predictores idénticas.

### 5.2. Evolución del dataset

| Etapa | Filas | Predictores |
|---|---:|---:|
| Datos originales | 445.909 | 78 |
| Eliminación de siete columnas redundantes | 445.909 | 71 |
| Primera deduplicación | 421.844 | 71 |
| Eliminación de `Destination Port` | 421.844 | 70 |
| Segunda deduplicación | 389.867 | 70 |

En total se retiraron 56.042 observaciones (aproximadamente el 12,57 % del archivo inicial) y ocho predictores. La segunda deduplicación eliminó registros legítimos según los conteos de clase de las etapas registradas.

### 5.3. Distribución binaria definitiva

| Clase | Etiqueta | Observaciones | Proporción aproximada |
|---|---:|---:|---:|
| BENIGN | 0 | 380.715 | 97,6525 % |
| ATTACK | 1 | 9.152 | 2,3475 % |
| **Total** | | **389.867** | **100 %** |

### 5.4. Código de preparación utilizado

El siguiente fragmento reproduce la estructura histórica del código de evaluación final. Las rutas relativas corresponden a la organización original entre ambos equipos; la versión preparada para publicación utiliza argumentos de línea de comandos (sección 12.2).

```python
import pandas as pd
import numpy as np
from pathlib import Path
from sklearn.model_selection import train_test_split

ruta_base = Path(__file__).resolve().parent
ruta_resultados = ruta_base.parent / "resultados_ml"

df = pd.read_csv(ruta_base / "Tuesday-WorkingHours.pcap_ISCX.csv")
df.columns = df.columns.str.strip()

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
    "Flow Duration", "Flow Packets/s", "Flow IAT Mean",
    "Flow IAT Max", "Flow IAT Min", "Fwd Header Length",
    "Bwd Header Length", "min_seg_size_forward"
]
for columna in columnas_negativas:
    X.loc[X[columna] < 0, columna] = np.nan

y = y.map({"BENIGN": 0, "FTP-Patator": 1, "SSH-Patator": 1})
assert y.notna().all(), "Existen etiquetas desconocidas"

df_limpio = pd.concat([X, y], axis=1).drop_duplicates()
df_limpio = df_limpio.drop(columns=["Destination Port"])
df_limpio = df_limpio.drop_duplicates()

X = df_limpio.drop(columns=["Label"])
y = df_limpio["Label"]
assert X.shape == (389867, 70)
assert X.duplicated().sum() == 0

X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42, stratify=y
)
```

## 6. Diseño experimental y preprocesamiento

### 6.1. Partición de datos

Se empleó una separación aleatoria estratificada 80/20 con `random_state=42`, preservando aproximadamente la distribución de clases.

| Partición | BENIGN | ATTACK | Total |
|---|---:|---:|---:|
| Entrenamiento | 304.571 | 7.322 | 311.893 |
| Test | 76.144 | 1.830 | 77.974 |
| **Total** | **380.715** | **9.152** | **389.867** |

En el conjunto de entrenamiento se utilizó `StratifiedKFold(n_splits=7, shuffle=True, random_state=42)`. Cada ajuste de validación utilizó seis folds y evaluó el restante. El test final no participó en la búsqueda de hiperparámetros de la configuración definitiva, aunque debe considerarse la posible exposición indirecta por experimentos con particiones anteriores.

### 6.2. Pipeline

```python
from sklearn.pipeline import Pipeline
from sklearn.impute import SimpleImputer
from sklearn.feature_selection import VarianceThreshold
from sklearn.model_selection import StratifiedKFold

preparacion_datos_resto = Pipeline([
    ("imputamos", SimpleImputer(strategy="median")),
    ("variance", VarianceThreshold(threshold=0))
])

cv = StratifiedKFold(n_splits=7, shuffle=True, random_state=42)

# modelo representa el estimador que se desea evaluar.
pipeline = Pipeline([
    ("preprocesamiento", preparacion_datos_resto),
    ("modelo", modelo)
])
```

La mediana reduce la influencia de valores extremos durante la imputación. `VarianceThreshold(threshold=0)` retira características constantes en la partición utilizada para el ajuste. Ambos transformadores se ajustan dentro del Pipeline en cada fold, evitando calcular estadísticas de imputación o varianza sobre los datos de validación.

No se aplicó estandarización a los modelos finales basados en árboles, ya que sus particiones no requieren que todas las características tengan una escala común. Las 70 variables corresponden al esquema de entrada del Pipeline, no necesariamente a la cantidad efectiva después de `VarianceThreshold`.

### 6.3. Métricas

Se definió F1 de la clase positiva como criterio principal de optimización. Se registraron además accuracy, precision, recall, F1 macro, balanced accuracy y average precision. Para diagnosticar sobreajuste se compararon F1 de entrenamiento y validación y se calculó la desviación estándar entre folds.

- **Precision:** proporción de flujos predichos como ataque que realmente pertenecen a la clase positiva.
- **Recall:** proporción de flujos maliciosos reales que son detectados.
- **F1:** media armónica de precision y recall, `2 × precision × recall / (precision + recall)`.
- **F1 macro:** promedio no ponderado del F1 de ambas clases.
- **Balanced accuracy:** promedio del recall de ambas clases.
- **Average Precision (AP):** resumen de la curva precision-recall basado en puntuaciones a diferentes umbrales; no es equivalente al F1 obtenido con un umbral fijo.
- **Brecha F1:** media de F1 de entrenamiento menos media de F1 de validación. Una brecha pequeña no garantiza buen desempeño si ambos resultados son bajos.

## 7. Baseline y comparación inicial

### 7.1. Clasificador de referencia

Se utilizó `DummyClassifier(strategy="most_frequent")`, que predice siempre la clase mayoritaria. Con la distribución del test definitivo, sus resultados esperados son accuracy de aproximadamente 97,65 %, balanced accuracy de 0,50, y recall y F1 de la clase ataque iguales a cero. La precision positiva es indefinida al no emitir predicciones positivas (Scikit-learn puede reportarla como cero).

Este contraste evidencia por qué un accuracy elevado no basta para evaluar un problema de detección de intrusiones. Los valores anteriores se derivan de la distribución de clases y la estrategia del baseline; no se presentan como una tabla recuperada de una ejecución independiente.

### 7.2. Modelos evaluados

- **Decision Tree:** árbol individual que construye particiones sucesivas según un criterio de impureza; ofrece una referencia interpretable, aunque puede presentar alta varianza.
- **Random Forest:** conjunto de árboles entrenados con aleatoriedad en muestras y características, cuyas predicciones se agregan para reducir la varianza.
- **HistGradientBoosting:** ensamble secuencial de árboles que aproxima las correcciones de la función de pérdida mediante histogramas de características, con regularización y control de complejidad.

### 7.3. Resultados antes de optimizar

Los siguientes resultados corresponden a la comparación inicial después de retirar el puerto y deduplicar nuevamente, con la validación estratificada definida para el proyecto. Se muestran medias de validación salvo donde se indica otra cosa.

| Métrica | Decision Tree | Random Forest | HistGradientBoosting |
|---|---:|---:|---:|
| Accuracy | 0,999792 | 0,999814 | 0,999907 |
| Precision | 0,995497 | 0,998902 | 0,999316 |
| Recall | 0,995630 | 0,993171 | 0,996722 |
| F1 | 0,995560 | 0,996026 | **0,998016** |
| F1 macro | 0,997727 | 0,997965 | 0,998984 |
| Balanced accuracy | 0,997761 | 0,996572 | 0,998353 |
| Average Precision | 0,991248 | 0,999733 | 0,999747 |
| Desviación estándar F1 | 0,001349 | 0,001448 | 0,001130 |
| F1 entrenamiento | 1,000000 | 1,000000 | 0,999670 |
| Brecha F1 | 0,004440 | 0,003974 | 0,001654 |
| Tiempo medio de ajuste (s) | 8,65 | 51,06 | 11,43 |

HistGradientBoosting obtuvo el mayor F1 inicial y la menor brecha. Decision Tree y Random Forest alcanzaron F1 de entrenamiento igual a uno, lo cual, junto con sus brechas mayores, motivó investigar configuraciones con mayor control de complejidad. Los tiempos se conservan como registros experimentales y no como benchmarks controlados entre máquinas.

## 8. Optimización de hiperparámetros

### 8.1. Estrategia

Se utilizó `RandomizedSearchCV` con `refit="f1"`, siete folds estratificados, `random_state=42`, `return_train_score=True` y `error_score="raise"`. A diferencia de una búsqueda exhaustiva, se muestreó un número limitado de combinaciones de cada espacio de hiperparámetros.

| Modelo | Candidatos | Ajustes CV |
|---|---:|---:|
| Decision Tree | 8 | 56 |
| Random Forest | 4 | 28 |
| HistGradientBoosting | 10 | 70 |
| **Total** | **22** | **154** |

A estos 154 ajustes se suman los tres reajustes finales de los mejores estimadores sobre todo el conjunto de entrenamiento. Las ejecuciones interrumpidas no se incluyen en este total planificado.

### 8.2. Espacios de búsqueda

| Hiperparámetro | Decision Tree | Random Forest | HistGradientBoosting |
|---|---|---|---|
| `max_depth` | 5, 10, 15, 20, None | 10, 15, 20, None | 3, 5, 8, 12, None |
| `min_samples_split` | 2, 5, 10, 20 | 2, 5, 10 | — |
| `min_samples_leaf` | 1, 2, 5, 10, 20 | 1, 2, 5, 10 | 5, 10, 20, 50 |
| `criterion` | gini, entropy | — | — |
| `ccp_alpha` | 0, 0.00001, 0.0001 | — | — |
| `n_estimators` | — | 50, 100, 150, 200 | — |
| `max_features` | — | sqrt, log2, 0.5 | — |
| `learning_rate` | — | — | 0.03, 0.05, 0.1, 0.2 |
| `max_iter` | — | — | 100, 150, 200, 300 |
| `max_leaf_nodes` | — | — | 15, 31, 63 |
| `l2_regularization` | — | — | 0, 0.01, 0.1, 1, 5 |
| `class_weight` | None, balanced | None, balanced, balanced_subsample | None, balanced |

En el Pipeline los nombres de los hiperparámetros se prefijaron con `modelo__`. El siguiente fragmento muestra la configuración de la búsqueda; `param_dist` e `iteraciones` corresponden a los espacios y presupuestos de la tabla anterior.

```python
from sklearn.model_selection import RandomizedSearchCV

scoring = [
    "accuracy", "precision", "recall", "f1",
    "f1_macro", "balanced_accuracy", "average_precision"
]

busqueda = RandomizedSearchCV(
    estimator=pipeline,
    param_distributions=param_dist[nombre],
    n_iter=iteraciones[nombre],
    random_state=42,
    return_train_score=True,
    n_jobs=4,
    pre_dispatch=4,
    refit="f1",
    cv=cv,
    scoring=scoring,
    verbose=2,
    error_score="raise"
)
busqueda.fit(X_train, y_train)
mejor_modelo = busqueda.best_estimator_
```

La configuración de cuatro trabajos paralelos corresponde a la estrategia utilizada en el Yoga. En Random Forest se evitó añadir paralelismo interno excesivo al paralelismo de la búsqueda. Durante las pruebas en el IdeaPad se utilizaron también configuraciones con `n_jobs=1`.

### 8.3. Tratamiento del desbalance

Se investigó `class_weight="balanced"`, que incrementa la influencia relativa de las observaciones minoritarias. Para dos clases, el peso por clase se calcula como `w_c = N / (K × N_c)`.

Con las cifras del dataset completo, los pesos ilustrativos son aproximadamente 0,512 para BENIGN y 21,30 para ATTACK. Cada muestra minoritaria tendría unas 41,6 veces el peso de una mayoritaria. Los pesos efectivos se obtienen sobre la partición utilizada en cada ajuste.

La ponderación no consiste en duplicar ni generar muestras. En los árboles afecta a los cálculos ponderados de impureza y en HistGradientBoosting a la función de pérdida ponderada. Las mejores configuraciones de Random Forest e HistGradientBoosting utilizaron `balanced`, mientras que Decision Tree obtuvo su mejor resultado sin ponderación. Como se cambiaron varios hiperparámetros simultáneamente, no se puede atribuir causalmente la mejora únicamente al balanceo.

### 8.4. Mejores configuraciones encontradas

| Hiperparámetro | Decision Tree | Random Forest | HistGradientBoosting |
|---|---|---|---|
| `max_depth` | 10 | None | 12 |
| `min_samples_split` | 5 | 10 | — |
| `min_samples_leaf` | 1 | 2 | 20 |
| `criterion` | entropy | — | — |
| `ccp_alpha` | 0 | — | — |
| `n_estimators` | — | 150 | — |
| `max_features` | — | 0.5 | — |
| `learning_rate` | — | — | 0.1 |
| `max_iter` | — | — | 150 |
| `max_leaf_nodes` | — | — | 31 |
| `l2_regularization` | — | — | 1 |
| `class_weight` | None | balanced | balanced |

La tabla contiene los hiperparámetros seleccionados en la búsqueda, no todos los parámetros internos o predeterminados de los estimadores.

### 8.5. Resultados optimizados

El registro histórico del proyecto es la fuente de las cifras de los modelos alternativos; el `resultados_optimizacion.csv` recuperado en la etapa de documentación contiene una única fila, correspondiente a HistGradientBoosting. Sus métricas y los parámetros de la sección 9 coinciden con esa evidencia. Los conteos de candidatos (8, 4 y 10) se confirmaron con los tres CSV de resultados de búsqueda. Los espacios completos y las métricas históricas de los otros modelos se reproducen del informe experimental previo; no se han contrastado de nuevo con el contenido íntegro de los objetos de búsqueda.

| Métrica | Decision Tree | Random Forest | HistGradientBoosting |
|---|---:|---:|---:|
| Accuracy | 0,999859 | 0,999910 | **0,999936** |
| Precision | 0,997677 | 0,998091 | **0,998363** |
| Recall | 0,996312 | 0,998088 | **0,998907** |
| F1 | 0,996993 | 0,998088 | **0,998635** |
| F1 macro | 0,998460 | 0,999021 | **0,999301** |
| Balanced accuracy | 0,998128 | 0,999021 | **0,999434** |
| Average Precision | 0,996596 | **0,999841** | 0,999759 |
| Desviación estándar F1 | 0,000912 | 0,001021 | **0,000538** |
| F1 entrenamiento | 0,998849 | 0,999522 | 0,999625 |
| Brecha F1 | 0,001856 | 0,001434 | **0,000990** |
| Tiempo medio de ajuste (s) | **10,70** | 263,90 | 10,82 |

### 8.6. Efecto de la optimización

| Modelo | F1 inicial | F1 optimizado | Mejora (puntos porcentuales) |
|---|---:|---:|---:|
| Decision Tree | 0,995560 | 0,996993 | +0,1433 |
| Random Forest | 0,996026 | 0,998088 | +0,2063 |
| HistGradientBoosting | 0,998016 | 0,998635 | +0,0618 |

Random Forest presentó la mayor mejora absoluta respecto de su configuración inicial. Sin embargo, el mejor F1 final correspondió a HistGradientBoosting. En los tres modelos se redujo la brecha entre entrenamiento y validación.

Random Forest e HistGradientBoosting incrementaron su recall a cambio de una pequeña disminución de precision respecto de sus respectivas configuraciones iniciales. Esto resulta compatible con un cambio en el compromiso entre detectar más casos positivos y producir falsas alarmas, aunque no permite aislar el efecto de `class_weight`.

## 9. Selección del modelo definitivo

Se seleccionó `HistGradientBoostingClassifier` por obtener el mejor F1, F1 macro, precision, recall y balanced accuracy, junto con la menor desviación estándar de F1 y la menor brecha entre entrenamiento y validación.

Durante las búsquedas, el tiempo medio de ajuste de Random Forest fue aproximadamente 24 veces mayor que el de HistGradientBoosting. Esta diferencia corresponde a las configuraciones y condiciones observadas, no a una medición de latencia de inferencia ni a un benchmark independiente del hardware y del paralelismo.

Random Forest obtuvo un Average Precision ligeramente superior. Esto no contradice la selección: AP mide el comportamiento del ordenamiento de puntuaciones a través de umbrales, mientras que F1 evalúa las clasificaciones en un punto de operación concreto. Las diferencias entre modelos son pequeñas y no se realizaron pruebas de significación estadística para declarar superioridad universal.

```python
from sklearn.ensemble import HistGradientBoostingClassifier

modelo_definitivo = HistGradientBoostingClassifier(
    min_samples_leaf=20,
    max_leaf_nodes=31,
    max_iter=150,
    max_depth=12,
    learning_rate=0.1,
    l2_regularization=1,
    class_weight="balanced",
    random_state=42
)
```

Esta es la configuración seleccionada. El objeto utilizado en la evaluación final fue el `best_estimator_` ya entrenado y guardado, no un estimador recién construido. No se realizó otra búsqueda con `GridSearchCV` ni un ajuste adicional del umbral: se conservó la regla de decisión predeterminada del clasificador. Se consideró que los resultados eran suficientes para el objetivo educativo del bloque.

## 10. Interpretabilidad

### 10.1. Metodología de Permutation Importance

Se aplicó `permutation_importance` al Pipeline completo. Esta técnica estima cuánto disminuye la métrica cuando se altera aleatoriamente el orden de los valores de una característica, manteniendo las demás sin cambios [3].

Para no utilizar el test final en esta etapa, se tomó el primer fold de validación cruzada. Se clonó el Pipeline optimizado, conservando sus hiperparámetros pero descartando sus parámetros aprendidos. Se entrenó el clon con seis folds y se calculó la importancia en el fold restante. Así, las observaciones del fold de análisis no participaron en el ajuste de ese clon, aunque sí pertenecían al procedimiento anterior de selección de hiperparámetros.

```python
import joblib
from sklearn.base import clone
from sklearn.inspection import permutation_importance

pipeline = joblib.load(
    ruta_resultados / "HistGradientBoostingClassifier_optimizado.joblib"
)
assert list(X.columns) == list(pipeline.feature_names_in_)

indice_train, indice_val = next(cv.split(X_train, y_train))
X_train_fold = X_train.iloc[indice_train]
y_train_fold = y_train.iloc[indice_train]
X_val_fold = X_train.iloc[indice_val]
y_val_fold = y_train.iloc[indice_val]

pipeline_validacion = clone(pipeline)
pipeline_validacion.fit(X_train_fold, y_train_fold)

importancia = permutation_importance(
    estimator=pipeline_validacion,
    X=X_val_fold,
    y=y_val_fold,
    scoring="f1",
    n_repeats=5,
    random_state=42,
    n_jobs=1
)

df_importancia = pd.DataFrame({
    "Caracteristica": X_val_fold.columns,
    "Importancia_media": importancia.importances_mean,
    "Importancia_std": importancia.importances_std
}).sort_values("Importancia_media", ascending=False, ignore_index=True)

df_importancia.to_csv(
    ruta_resultados / "importancia_caracteristicas.csv", index=False
)
```

Se efectuó un único entrenamiento adicional, una evaluación de referencia y 350 evaluaciones mediante permutaciones (70 características por cinco repeticiones). El modelo definitivo original permaneció intacto.

### 10.2. Resultados

La tabla de importancias fue contrastada con el archivo recuperado `results/importancia_caracteristicas.csv`. Los cinco primeros valores medios son 0,0602061604; 0,0402360412; 0,0143000952; 0,0117815410 y 0,0060588900, respectivamente. Un valor nulo o negativo de importancia no implica que deba eliminarse automáticamente una característica: el resultado depende del fold, de las correlaciones y del modelo.

| Posición | Característica | Importancia media | Desviación estándar |
|---:|---|---:|---:|
| 1 | `min_seg_size_forward` | 0,060206 | 0,004325 |
| 2 | `Bwd Header Length` | 0,040236 | 0,001157 |
| 3 | `Init_Win_bytes_forward` | 0,014300 | 0,000393 |
| 4 | `Init_Win_bytes_backward` | 0,011782 | 0,001457 |
| 5 | `Fwd Packet Length Max` | 0,006059 | 0,000838 |
| 6 | `Fwd IAT Min` | 0,004952 | 0,000707 |
| 7 | `Average Packet Size` | 0,004755 | 0,000793 |
| 8 | `Flow Bytes/s` | 0,001913 | 0,000801 |
| 9 | `SYN Flag Count` | 0,001631 | 0,000235 |
| 10 | `Total Length of Fwd Packets` | 0,001438 | 0,000606 |
| 11 | `URG Flag Count` | 0,001435 | 0,000522 |
| 12 | `Flow Duration` | 0,001428 | 0,000676 |
| 13 | `Fwd IAT Mean` | 0,000860 | 0,000557 |
| 14 | `Fwd Packets/s` | 0,000385 | 0,000559 |
| 15 | `Flow Packets/s` | 0,000383 | 0,000192 |

### 10.3. Interpretación desde ciberseguridad

La permutación de `min_seg_size_forward` produjo una caída media de F1 de 6,0206 puntos porcentuales y la de `Bwd Header Length` una caída de 4,0236 puntos. Las ventanas TCP iniciales también presentaron una influencia destacada. En términos generales, las variables de mayor importancia describen longitudes, cabeceras, ventanas de comunicación y tiempos de llegada de paquetes [2].

Estos hallazgos permiten identificar patrones en los que el modelo se apoya, pero no demuestran que un determinado tamaño de cabecera o ventana TCP sea intrínsecamente malicioso. Pueden reflejar características del sistema operativo, el cliente, el servidor, la herramienta de captura o los escenarios específicos de fuerza bruta.

La importancia medida es una caída de F1, no un porcentaje de contribución que deba sumar 100 %. Las características correlacionadas pueden compensarse entre sí y reducir sus importancias individuales. La desviación estándar representa las cinco permutaciones realizadas en un mismo fold y no la variabilidad de importancia entre capturas independientes.

Se conservaron los 70 predictores de entrada; no se realizó selección adicional ni se modificó el modelo después de este análisis.

## 11. Evaluación definitiva

### 11.1. Procedimiento

Se recuperó el Pipeline original optimizado, ajustado previamente sobre todo `X_train`, y se realizaron predicciones sobre las 77.974 observaciones del test final. No se utilizó el clon de interpretabilidad ni se volvió a entrenar el modelo. El código comprobó la coincidencia de los nombres y orden de las características con `feature_names_in_`.

```python
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    balanced_accuracy_score, average_precision_score, roc_auc_score,
    confusion_matrix, classification_report
)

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
pd.DataFrame([resultados_test]).to_csv(
    ruta_resultados / "resultados_test_final.csv", index=False
)
matriz = confusion_matrix(y_test, y_pred, labels=[0, 1])
tn, fp, fn, tp = matriz.ravel()

joblib.dump(pipeline, ruta_resultados / "modelo_final_intrusion.joblib")
```

Se utilizó `predict()` para obtener etiquetas y `predict_proba()` para métricas basadas en puntuaciones. La columna de índice 1 corresponde a la clase positiva en este modelo con etiquetas binarias 0 y 1. No se comprobó calibración probabilística.

### 11.2. Métricas finales y comparación con CV

| Métrica | Validación cruzada | Test final |
|---|---:|---:|
| Accuracy | 0,999936 | 0,999962 |
| Precision | 0,998363 | 0,998908 |
| Recall | 0,998907 | 0,999454 |
| F1 | 0,998635 | 0,999181 |
| F1 macro | 0,999301 | 0,999580 |
| Balanced accuracy | 0,999434 | 0,999714 |
| Average Precision | 0,999759 | 0,999855 |
| ROC-AUC | No registrado | 0,999995 |

No se observó una caída de rendimiento en el test respecto de las medias de validación. El F1 final fue aproximadamente 0,0546 puntos porcentuales mayor. Este resultado es consistente con el desempeño interno observado, pero no demuestra generalización externa ni ausencia absoluta de sobreajuste.

### 11.3. Matriz de confusión

| Clase real / Predicción | BENIGN | ATTACK | Total |
|---|---:|---:|---:|
| BENIGN | 76.142 (TN) | 2 (FP) | 76.144 |
| ATTACK | 1 (FN) | 1.829 (TP) | 1.830 |
| **Total** | **76.143** | **1.831** | **77.974** |

Se clasificaron correctamente 77.971 flujos y se cometieron tres errores.

- **Verdaderos negativos:** 76.142 flujos legítimos identificados correctamente.
- **Falsos positivos:** dos flujos legítimos que producirían alertas incorrectas.
- **Falsos negativos:** un flujo malicioso no detectado.
- **Verdaderos positivos:** 1.829 flujos maliciosos detectados.

La tasa de falsos positivos calculada a partir de la matriz es aproximadamente 0,00263 % de los flujos legítimos. La tasa de falsos negativos es aproximadamente 0,05464 % de los flujos maliciosos. En una red real, incluso una tasa reducida de falsas alarmas puede producir una cantidad considerable de alertas debido al volumen de tráfico; además, no se puede extrapolar esta tasa a otros entornos sin validación.

### 11.4. Reporte de clasificación

| Clase / promedio | Precision | Recall | F1-score | Support |
|---|---:|---:|---:|---:|
| BENIGN | 0,999987 | 0,999974 | 0,999980 | 76.144 |
| ATTACK | 0,998908 | 0,999454 | 0,999181 | 1.830 |
| Macro avg | 0,999447 | 0,999714 | 0,999580 | 77.974 |
| Weighted avg | 0,999962 | 0,999962 | 0,999962 | 77.974 |

El modelo detectó el 99,9454 % de los flujos positivos del test y el 99,9974 % de los negativos. Estos indicadores son más informativos que accuracy aislado en un conjunto desbalanceado.

## 12. Persistencia y reproducibilidad

### 12.1. Artefactos del proyecto

Durante la búsqueda se guardaron los objetos `RandomizedSearchCV`, los mejores estimadores y los resultados de cada candidato. Después se guardaron las importancias y los resultados finales.

| Archivo o patrón | Contenido |
|---|---|
| `<Modelo>_busqueda.joblib` | Objeto de búsqueda ajustado |
| `<Modelo>_optimizado.joblib` | Pipeline optimizado |
| `<Modelo>_cv_results.csv` | Resultados de los candidatos |
| `<Modelo>_mejor_resultado.csv` | Resultados de la configuración seleccionada |
| `resultados_optimizacion.csv` | Resultados de optimización; la copia recuperada contiene solo el modelo elegido |
| `importancia_caracteristicas.csv` | Importancias de las 70 características |
| `resultados_test_final.csv` | Métricas definitivas de test |
| `matriz_confusion_final.csv` | Matriz de confusión numérica |
| `matriz_confusion_final.png` | Gráfico generado por Matplotlib |
| `reporte_clasificacion_final.csv` | Métricas por clase |
| `modelo_final_intrusion.joblib` | Pipeline original seleccionado y evaluado |

La persistencia del Pipeline permite conservar los transformadores ajustados y el clasificador en un único objeto, evitando repetir entrenamiento e imputación durante la inferencia. El archivo definitivo es una copia persistida del Pipeline optimizado, no un nuevo modelo ajustado con el test.

### 12.2. Estructura del repositorio independiente

La carpeta de proyecto independiente ya contiene el código de la API, el modelo definitivo, los seis artefactos pequeños de resultados, el script de evaluación, el script de consistencia, la suite funcional independiente, Dockerfile, .dockerignore y requirements.txt. Para reproducir la evaluación se prepara además requirements-eval.txt, que incorpora Matplotlib 3.11.2, versión comprobada en el entorno local. El repositorio remoto se creó en [GitHub](https://github.com/LuisFelipeVizcaino/ML-Network-Intrusion-Detection); el autor indicó que completó la publicación. La presente revisión incorpora los ensayos posteriores. El [README](README.md) muestra el árbol de archivos y las instrucciones de uso. El CSV original, el entorno virtual, los modelos descartados y los objetos de búsqueda permanecen fuera del repositorio previsto.

El archivo `ML-Network-Intrusion-Detection.py` contiene la limpieza, reconstrucción del split y evaluación del modelo optimizado previamente guardado. No contiene los entrenamientos ni la búsqueda completa desde cero. Los fragmentos del presente informe recuperan las etapas históricas y su metodología; no equivalen a un script integral de reentrenamiento verificado. El script `probar_api.py` contiene la prueba de consistencia y `probar_api_funcional.py` la suite HTTP independiente con datos sintéticos. Los scripts de consistencia y evaluación se parametrizaron con `argparse`: `--dataset` es obligatorio y `--reference-model` utiliza por defecto el Pipeline publicado. La consistencia admite `--url`; la evaluación admite `--output-dir` y guarda por defecto en `results/reproduced/`, sin sobrescribir las evidencias originales.

La evaluación parametrizada se ejecutó satisfactoriamente con el modelo incluido en el repositorio: recuperó los valores originales de las métricas a seis decimales y la matriz de confusión exacta (TN=76.142, FP=2, FN=1, TP=1.829). Se reprodujo la evaluación, no el ajuste de los estimadores. Los comandos de instalación y ejecución se incluyen en el README actualizado.

### 12.3. Entorno reproducible

Las versiones efectivamente verificadas en el IdeaPad y el contenedor Linux son las siguientes:

| Dependencia | Versión |
|---|---|
| Python | 3.14.4 |
| scikit-learn | 1.10.0 |
| NumPy | 2.5.2 |
| pandas | 3.0.5 |
| SciPy | 1.18.1 |
| joblib | 1.6.0 |
| threadpoolctl | 3.7.0 |
| FastAPI | 0.167.0 |
| Pydantic | 2.14.4 |
| pydantic-core | 2.50.5 |
| Uvicorn | 0.56.0 |
| python-multipart | 0.0.34 |
| requests | 2.34.2 |

`pip check` no encontró incompatibilidades declaradas en ambos entornos. Scikit-learn 1.10.0 coincide con el entrenamiento original del Yoga; no se ha recuperado el inventario completo de ese equipo. Por tanto, las versiones anteriores constituyen el entorno de inferencia validado, no una afirmación de identidad con todas las dependencias de entrenamiento. El manifiesto transitivo puede guardarse con `docker exec intrusion-api python -m pip freeze`; el Dockerfile actual instala `requirements.txt`, no un lockfile completo. No se han calculado huellas del CSV ni del modelo definitivo. Joblib debe utilizarse únicamente con artefactos propios o de procedencia confiable [4].

## 13. Dificultades técnicas

El proyecto tuvo varias interrupciones de entrenamiento asociadas a la disponibilidad de los equipos y a descargas de batería. Para evitar repetir búsquedas completadas, se implementó persistencia por modelo, comprobando la existencia del artefacto antes de volver a entrenarlo y utilizando archivos temporales para reducir el riesgo de escrituras incompletas.

Al transferir los modelos mediante OneDrive surgieron problemas de localización: `resultados_ml` estaba en el directorio padre del proyecto. Se corrigió la ruta con `ruta_base.parent / "resultados_ml"` y se utilizó esa misma referencia para leer y guardar resultados.

La primera recuperación del Pipeline en el IdeaPad generó `InconsistentVersionWarning`: el modelo había sido guardado con Scikit-learn 1.10.0, pero el entorno local utilizaba 1.9.1. El ajuste del clon falló. Se actualizó el entorno virtual a 1.10.0 y se verificó la versión antes de ejecutar nuevamente. Posteriormente, la interpretación y la evaluación final finalizaron correctamente.

Durante el entrenamiento del clon apareció una advertencia de OpenMP relacionada con la detección de la política de espera de los hilos y la carga de una DLL en un subproceso. El programa continuó y guardó las importancias. La advertencia no demuestra que las predicciones sean inválidas, pero evidencia la conveniencia de verificar dependencias y aislar el entorno antes de desplegar el servicio.

Durante la preparación del despliegue, WSL presentó el error `0xc004000d`; una nueva ejecución después del reinicio permitió completar la instalación. Docker Desktop se verificó con `hello-world`. La primera construcción falló por ausencia de `Dockerfile`, solucionada al crear el archivo sin extensión. Al separar el repositorio de los ejercicios de Python, la prueba falló por la ubicación del módulo `api` y posteriormente por una ruta antigua del CSV. Se resolvió ejecutando el intérprete del entorno virtual anterior desde la raíz nueva y corrigiendo la ruta del dataset. No se cambió la política de ejecución de PowerShell ni se reinstalaron librerías del host. El contenedor no necesitó reconstruirse por esos cambios en las pruebas.

## 14. Limitaciones y amenazas a la validez

1. **Cobertura limitada:** se estudió exclusivamente la captura del martes y dos familias de tráfico malicioso asociadas a fuerza bruta. No se incluyeron DDoS, explotación web ni botnets en el entrenamiento. Posteriormente se probaron dos flujos DoS Hulk y dos DDoS de una fuente secundaria: ninguno fue detectado (sección 15.8). No se realizó una evaluación representativa de esas familias ni de explotación web o botnets.
2. **Separación aleatoria:** la estratificación mantiene la proporción de clases, pero no separa necesariamente sesiones, dispositivos, campañas o periodos de captura relacionados.
3. **Selección exploratoria:** hubo experimentos con particiones anteriores, incluyendo la retirada del puerto; no puede garantizarse que el test definitivo fuese completamente independiente de todas las decisiones exploratorias.
4. **Atajos de aprendizaje:** cabeceras y ventanas TCP pueden representar características propias del escenario de captura. La eliminación del puerto reduce un atajo concreto, pero no elimina todos los posibles sesgos.
5. **Desbalance y cambio de distribución:** la proporción de ataques de una red real puede diferir sustancialmente de la observada en el dataset. El valor predictivo y la tasa de alertas pueden cambiar.
6. **Interpretabilidad parcial:** Permutation Importance se calculó en un único fold cuyos datos habían participado en la selección previa de hiperparámetros. No permite inferencias causales ni garantiza estabilidad entre redes.
7. **Umbral y calibración:** se empleó la decisión predeterminada; no se optimizó el umbral para un coste operacional de falsos negativos y positivos ni se comprobó la calibración de probabilidades.
8. **Rendimiento operativo:** no se midieron latencia de inferencia, throughput, consumo de recursos del servicio, disponibilidad ni capacidad de procesar tráfico en tiempo real.
9. **Compatibilidad del extractor:** no se comprobó todavía que un extractor de flujos externo produzca las mismas definiciones, unidades, direcciones y valores especiales que el CSV utilizado.
10. **Trazabilidad de cifras iniciales:** los recuentos de EDA y las métricas de experimentos anteriores se reconstruyeron a partir de los registros disponibles del proyecto. No se volvió a ejecutar el análisis sobre el CSV original para redactar este informe. Los resultados finales sí corresponden a la salida de terminal registrada al completar la evaluación.

11. **Seguridad del servicio:** se configuró acceso local y ejecución no root, pero no se realizaron auditorías de seguridad, pruebas de carga máxima, autenticación ni TLS para exposición pública.
12. **Paridad acotada:** la prueba compara preprocesamiento de referencia con el módulo local y scores HTTP de 82 casos; no inspecciona directamente la matriz interna del contenedor ni demuestra equivalencia para toda entrada posible.

Como extensión metodológica, se recomienda reservar una captura nueva e independiente, emplear separación temporal o agrupada cuando se disponga de identificadores apropiados y comparar el comportamiento bajo diferentes tasas de ataques. Si se ajusta el modelo a partir de esos resultados, se necesitará otra partición independiente para una nueva evaluación definitiva.

## 15. Implementación de la API y despliegue

### 15.1. Arquitectura de inferencia

La implementación se realizó con FastAPI y Pydantic. Uvicorn ejecuta `api.main:app`; `inference.py` carga el Pipeline definitivo una vez por proceso, verifica el ajuste, las 70 características y clases `[0, 1]`, y expone información y predicciones. `preprocessing.py` valida y normaliza nombres, rechaza características ausentes y organiza las columnas según `feature_names_in_`. `schemas.py` define el contrato JSON y `main.py` integra los seis endpoints.

```mermaid
flowchart TD
    A[JSON individual / lote / CSV] --> B[FastAPI y Pydantic]
    B --> C[Validación y orden de columnas]
    C --> D[Limpieza: infinitos y negativos incoherentes]
    D --> E[Pipeline persistido]
    E --> F[SimpleImputer y VarianceThreshold ajustados]
    F --> G[HistGradientBoosting]
    G --> H[Predicción y attack_score]
```

### 15.2. Decisiones del preprocesamiento de inferencia

Se normalizan espacios de nombres de columnas y se verifican claves por cada flujo JSON antes de crear un solo DataFrame por lote. Este diseño evita que Pandas oculte una característica ausente de una fila rellenándola automáticamente con `NaN`. Para CSV se ignoran columnas adicionales, incluyendo etiqueta y puerto; en JSON se rechazan. Se verifica al cargar el módulo que las ocho columnas de limpieza pertenezcan al esquema del modelo.

El siguiente fragmento resume las operaciones centrales; no sustituye el módulo completo:

```python
X = df.loc[:, CARACTERISTICAS].copy()
# El módulo real comprueba conversiones por columna y localiza errores.
X = X.apply(pd.to_numeric, errors="raise").astype("float64")
X = X.replace([np.inf, -np.inf], np.nan)
for columna in COLUMNAS_NEGATIVAS:
    X.loc[X[columna] < 0, columna] = np.nan
```

No se deduplican las solicitudes de inferencia: una predicción corresponde a cada flujo recibido. No se llama a `fit` ni a `fit_transform` en la API. El imputador y el filtro de varianza ya ajustados se conservan dentro del Pipeline. Se comprueba la presencia del paso `modelo` y que el archivo de métricas tenga exactamente una fila, serializando valores no finitos a `null` en la respuesta de información.

### 15.3. Contrato HTTP

| Endpoint | Función |
|---|---|
| `GET /health` | Estado, modelo cargado y versión |
| `GET /model-info` | Hiperparámetros y métricas finales |
| `GET /features` | Nombres y orden de las 70 características |
| `POST /predict` | Predicción individual JSON |
| `POST /predict/batch` | Entre 1 y 1.000 flujos JSON |
| `POST /predict/csv` | CSV de hasta 15 MiB y 10.000 filas |

La API aplica ambos límites CSV de manera independiente. JSON admite números finitos y `null`, no cadenas numéricas ni infinitos; CSV convierte los infinitos en faltantes. El endpoint utiliza `python-multipart`; se implementó un manejador de errores de validación para evitar devolver los valores inválidos no serializables. Los códigos usados incluyen 422 para datos inválidos, 413 para límites CSV, 415 para extensión incorrecta y 503 para información del modelo no disponible.

Respuesta individual real de la prueba funcional:

```json
{
  "prediction": 0,
  "classification": "BENIGN",
  "attack_score": 0.000028707950709809693,
  "model_version": "1.0.0"
}
```

La clasificación proviene de `pipeline.predict()`. El score proviene de `predict_proba()` para la clase 1. Se cambió el nombre de `attack_probability` a `attack_score` y se eliminó `benign_probability` para no inducir una interpretación de probabilidad calibrada. Las respuestas por lote contienen los conteos y la lista de predicciones, en orden de entrada. Los ejemplos de solicitudes están en el README.

### 15.4. Pruebas funcionales en Windows y Docker

Se ejecutaron los seis endpoints y nueve muestras reales: tres BENIGN, tres FTP-Patator y tres SSH-Patator. Las nueve clasificaciones coincidieron con sus etiquetas; los scores de benignos fueron aproximadamente 0,000029–0,000076 y los de ataques 0,999960–0,999972. Estos flujos pueden haber participado en entrenamiento. La prueba confirmó la equivalencia de clasificaciones y scores entre los endpoints de predicción dentro de tolerancia. También verificó rechazo de claves faltantes, extras y tipos inválidos (422), archivo con extensión incorrecta (415), admisión de nulos y tratamiento de negativos e infinitos mediante casos controlados. No fue una nueva evaluación estadística.

Posteriormente se creó `probar_api_funcional.py`, independiente del dataset y del modelo local. Consulta los tres GET, verifica las 70 características, comprueba predicciones individuales, batch y CSV con datos sintéticos, y compara casos de nulos, negativos e infinitos. Verifica el rechazo de campos faltantes, extras, tipos incorrectos y batch vacío (422), así como extensión incorrecta (415). La ejecución contra Docker el 13 de diciembre de 2026 terminó con `PRUEBAS FUNCIONALES HTTP SUPERADAS`. No equivale a recuperar la suite histórica exacta de nueve flujos reales. No incluye pruebas de carga ni de todos los límites.

### 15.5. Prueba de consistencia con la referencia

La comparación de endpoints entre sí podía ocultar un error compartido. Por ello se implementó un segundo script con limpieza de referencia independiente del módulo de API. Se reconstruyó la partición estratificada del código final, se seleccionaron 60 observaciones de test (20 por etiqueta original), se buscaron casos especiales reales y se añadieron casos controlados. Las 77.974 filas reconstruidas contenían 29 con infinitos, 98 con negativos sujetos a limpieza y 23 con nulos; las categorías pueden solaparse. De los casos especiales seleccionados quedaron 10 filas después de deduplicar. Se añadieron 12 casos controlados: ocho negativos incoherentes, infinito positivo, infinito negativo, nulo y `-1` conservado en una ventana TCP.

```python
assert_frame_equal(X_referencia, X_api, check_dtype=False, check_exact=True)
np.testing.assert_array_equal(predicciones_referencia, predicciones_api)
np.testing.assert_allclose(scores_referencia, scores_api, rtol=1e-7, atol=1e-9)
```

El primer assert compara valores, nulos y orden de columnas de la función original de limpieza frente al módulo local; no exige el mismo dtype. Los dos restantes comparan las respuestas HTTP contra el modelo optimizado original cargado en el host. En Windows y en la repetición contra Docker se registró:

| Indicador | Windows | Docker/Linux |
|---|---:|---:|
| Flujos probados | 82 | 82 |
| Clasificaciones CSV y JSON batch equivalentes | Sí | Sí |
| Diferencia máxima de scores CSV | 0,0 | 0,0 |
| Diferencia máxima de scores JSON | 0,0 | 0,0 |

El preprocesamiento local también resultó equivalente. Tras parametrizar el script, se repitió la prueba utilizando el Pipeline publicado como referencia y la API en Docker: los 82 casos volvieron a coincidir, con diferencia máxima de scores de 0,0 en CSV y JSON. En esta repetición se comprobó la paridad del artefacto distribuido, no la independencia del modelo de referencia. La matriz interna del contenedor no se extrajo: la paridad de Linux se observa a través de la respuesta HTTP. La prueba no cubre todas las entradas ni mide capacidad predictiva externa.

### 15.6. Docker: construcción y validación

La imagen `ml-intrusion-api:1.0.0` se construyó sobre `python:3.14.4-slim`. Se instaló `libgomp1`, se fijaron las versiones de las dependencias principales y se ejecutó `pip check`. El Dockerfile copia solo el código de API, el Pipeline y las métricas finales. Se crea `appuser` y se configura como usuario de ejecución sin privilegios administrativos. El comando de arranque es:

```dockerfile
CMD ["python", "-m", "uvicorn", "api.main:app", "--host", "0.0.0.0", "--port", "8000"]
```

`.dockerignore` excluye todo por defecto y permite solo requirements, código de API, modelo definitivo y CSV de métricas; excluye cachés Python. La construcción registrada duró 239,2 s y transfirió 440,50 kB de contexto, sin el dataset ni el entorno virtual. El archivo modelo definitivo tiene 423.205 bytes. La ejecución se realizó mediante:

```powershell
docker build -t ml-intrusion-api:1.0.0 .
docker run -d --name intrusion-api -p 127.0.0.1:8000:8000 ml-intrusion-api:1.0.0
docker logs intrusion-api
docker exec intrusion-api python -m pip check
```

Se confirmó la carga de las 70 características, el inicio de Uvicorn, las dependencias del contenedor y la paridad de 82 casos. El puerto se publicó exclusivamente en localhost. El contexto Docker fue Linux x86_64 sobre WSL 2, con 2 CPU y 4,746 GiB disponibles; estos recursos no constituyen una prueba de capacidad máxima. No se ha publicado la imagen en un registro externo. El README detalla comandos de reproducción.

### 15.7. Trabajo pendiente y alcance operacional

El dashboard Streamlit se mantiene pendiente y consumirá la API por HTTP. No está implementado en esta versión. La extracción de PCAP y la validación del esquema de un extractor externo, por ejemplo CICFlowMeter, se consideran extensiones distintas [2]. El modelo no captura tráfico por sí mismo.

Antes de un uso operacional se requerirían validación externa, pruebas de rendimiento y concurrencia, control de tamaño de solicitudes antes del procesamiento multipart, autenticación, transporte seguro, monitorización de deriva, protección de datos de red y evaluación del umbral. No se recomienda bloquear tráfico automáticamente con el modelo actual.

### 15.8. Pruebas exploratorias de generalización mediante Swagger UI (13 de diciembre de 2026)

#### Objetivo y procedimiento

Después de validar la integración y reproducir la evaluación original, se investigó el comportamiento del modelo 1.0.0 ante muestras públicas de tráfico benigno, ataques conocidos (FTP-Patator y SSH-Patator) y familias ausentes del entrenamiento (DoS Hulk y DDoS). No se modificaron el Pipeline, el umbral de decisión ni el preprocesamiento. No hubo reentrenamiento.

Se utilizó el contenedor `intrusion-api` y la interfaz Swagger UI (`http://localhost:8000/docs`). En cada ensayo se abrió `POST /predict/csv`, se seleccionó **Try it out**, se cargó el CSV y se ejecutó la solicitud. Se compararon las predicciones devueltas, en orden de entrada, con la columna `Label` de los archivos. La API ignora esa columna durante la inferencia: la referencia binaria utilizada para evaluar fue BENIGN = 0 y cualquier etiqueta de ataque de estas muestras = 1. El servicio devuelve conteos, etiqueta, `attack_score` y versión del modelo.

#### Procedencia y composición

Las muestras se prepararon a partir de registros públicos atribuidos a CIC-IDS2017: la primera desde la vista pública en Hugging Face [7], y las dos mixtas desde un CSV de un repositorio de terceros [8], según el registro de preparación de las pruebas. Se adaptaron los nombres de las columnas al esquema de entrada del modelo; no se generaron flujos sintéticos para estos ensayos. En la primera muestra se conservó la precisión numérica disponible en la vista pública. Se verificaron los tres CSV utilizados: cada uno tiene 70 predictores y una etiqueta, con las siguientes composiciones. No se volvió a cotejar cada valor con la fuente remota ni se confirmó la captura exacta de las filas benignas.

| Archivo | BENIGN | FTP-Patator | SSH-Patator | DoS Hulk | DDoS | Total |
|---|---:|---:|---:|---:|---:|---:|
| `muestra_real_benign.csv` | 6 | 0 | 0 | 0 | 0 | 6 |
| `muestra_mixta_dos_ddos.csv` | 4 | 0 | 0 | 2 | 2 | 8 |
| `muestra_ftp_ssh.csv` | 4 | 3 | 3 | 0 | 0 | 10 |

Los cuatro flujos benignos de las dos muestras mixtas son idénticos, en el mismo orden. Por tanto, las 24 predicciones de los tres ensayos no representan 24 observaciones independientes. Tampoco se garantiza que las muestras de ataques conocidos o benignos estuvieran excluidas del entrenamiento original.

#### Resultados observados

| Ensayo | TN | FP | FN | TP | Accuracy | Precision ATTACK | Recall ATTACK | F1 ATTACK | Balanced accuracy |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Test original (77.974) | 76.142 | 2 | 1 | 1.829 | 99,9962 % | 99,8908 % | 99,9454 % | 99,9181 % | 99,9714 % |
| Seis benignos | 6 | 0 | 0 | 0 | 100 % | — | — | — | — |
| DoS Hulk y DDoS | 4 | 0 | 4 | 0 | 50 % | — | 0 % | 0 % | 50 % |
| FTP y SSH | 4 | 0 | 0 | 6 | 100 % | 100 % | 100 % | 100 % | 100 % |

La precisión positiva es indefinida cuando no existen predicciones positivas. En la muestra exclusivamente benigna tampoco existe soporte positivo para calcular recall; se omiten F1 positivo y balanced accuracy binaria en ese caso. En la segunda prueba F1 es cero por su expresión en función de TP, FP y FN. La especificidad fue 100 % en las tres muestras pequeñas, sin que esto permita estimar una tasa operacional de falsas alarmas.

La segunda prueba devolvió ocho clasificaciones BENIGN: dos DoS Hulk y dos DDoS quedaron sin detectar. La tercera devolvió cuatro BENIGN y seis ATTACK, detectando los tres FTP-Patator y los tres SSH-Patator. La primera devolvió seis BENIGN.

#### Registro de scores individuales

Los valores siguientes provienen de las respuestas JSON registradas por el autor. Se muestran como scores en escala de 0 a 1, no como probabilidades calibradas. La etiqueta real procede del CSV, no de la respuesta de la API.

| Ensayo | Fila | Etiqueta real | Predicción | attack_score |
|---|---:|---|---|---:|
| 1 | 1 | BENIGN | BENIGN | 0.000050799723 |
| 1 | 2 | BENIGN | BENIGN | 0.000066197259 |
| 1 | 3 | BENIGN | BENIGN | 0.000069704843 |
| 1 | 4 | BENIGN | BENIGN | 0.000069704843 |
| 1 | 5 | BENIGN | BENIGN | 0.000050799723 |
| 1 | 6 | BENIGN | BENIGN | 0.000041176618 |
| 2 | 1 | BENIGN | BENIGN | 0.000030605634 |
| 2 | 2 | BENIGN | BENIGN | 0.000892516602 |
| 2 | 3 | BENIGN | BENIGN | 0.000028707951 |
| 2 | 4 | BENIGN | BENIGN | 0.000181093110 |
| 2 | 5 | DoS Hulk | BENIGN | 0.000036281763 |
| 2 | 6 | DoS Hulk | BENIGN | 0.000026916056 |
| 2 | 7 | DDoS | BENIGN | 0.000103861384 |
| 2 | 8 | DDoS | BENIGN | 0.000051273552 |
| 3 | 1 | BENIGN | BENIGN | 0.000030605634 |
| 3 | 2 | BENIGN | BENIGN | 0.000892516602 |
| 3 | 3 | BENIGN | BENIGN | 0.000028707951 |
| 3 | 4 | BENIGN | BENIGN | 0.000181093110 |
| 3 | 5 | FTP-Patator | ATTACK | 0.999959653767 |
| 3 | 6 | FTP-Patator | ATTACK | 0.999959653767 |
| 3 | 7 | FTP-Patator | ATTACK | 0.999972405373 |
| 3 | 8 | SSH-Patator | ATTACK | 0.999972405373 |
| 3 | 9 | SSH-Patator | ATTACK | 0.999972405373 |
| 3 | 10 | SSH-Patator | ATTACK | 0.999972405373 |

#### Comparación de scores por familia

| Familia | Muestra | Score medio (%) | Detección |
|---|---|---:|---:|
| BENIGN | 1 | 0.00580638 | No aplica (clase negativa) |
| BENIGN | 2 | 0.02832308 | No aplica (clase negativa) |
| DoS Hulk | 2 | 0.00315989 | 0/2 |
| DDoS | 2 | 0.00775675 | 0/2 |
| FTP-Patator | 3 | 99.99639043 | 3/3 |
| SSH-Patator | 3 | 99.99724054 | 3/3 |

Los scores de las familias desconocidas se solapan con los del tráfico benigno. En particular, el mayor score entre los cuatro ataques desconocidos es inferior al mayor score benigno de la muestra mixta. Un simple cambio de umbral sobre estos scores no separaría perfectamente todos los benignos de todos los ataques desconocidos. No se ajustó el umbral a partir de estos ensayos.

#### Interpretación y limitaciones

El rendimiento de la evaluación interna no se trasladó a los cuatro ataques de familias ausentes del entrenamiento. El resultado es compatible con un cambio de distribución (`distribution shift`) y una especialización del clasificador supervisado en patrones de FTP y SSH. No demuestra por sí solo cuál es la causa: también podrían influir diferencias de extracción, procesamiento, unidades o selección de registros en la fuente secundaria. La salida con scores muy bajos para ataques no detectados refuerza que un score extremo no garantiza una predicción correcta. No se efectuó un estudio de calibración.

Estas pruebas son exploratorias: muestras pequeñas, no aleatorias, con filas repetidas entre ensayos y procedencia secundaria del mismo corpus. No permiten estimar el recall global de DoS o DDoS, ni constituyen validación externa independiente. Para confirmar el alcance sería necesario evaluar capturas completas o muestras representativas de días no utilizados, comprobar las definiciones y unidades de las características y, posteriormente, utilizar datos de una red independiente. Cualquier ajuste motivado por esos resultados exigiría reservar otro conjunto de evaluación. No se recomienda utilizar el modelo como IDS universal ni bloquear tráfico automáticamente.

#### Trazabilidad de los archivos de prueba

Se registran las huellas SHA-256 de los CSV exactos disponibles durante la actualización del informe, para identificar las muestras si se conservan por separado. No son huellas del dataset original completo.

| Archivo | SHA-256 |
|---|---|
| `muestra_real_benign.csv` | `6b048d4984b52e23187af0e9f2d4f0f76ce743a71199fa8ea19a2b7ff53c93fd` |
| `muestra_mixta_dos_ddos.csv` | `6a7c21bac986a847370f5c72e37d765953bd09707412e97ff9851d17f5fb5ad0` |
| `muestra_ftp_ssh.csv` | `6e783c39d1298ca301f7e41aafe700a28601a9a6924ef98ee385a358ff971be8` |

## 16. Conclusiones

El proyecto permitió aplicar de manera integrada los conocimientos de Machine Learning clásico a un problema de ciberseguridad. La preparación de datos fue una fase determinante: se identificaron valores no finitos, inconsistencias físicas, redundancias y duplicados; se investigó el efecto del puerto de destino y se construyó un conjunto de 389.867 flujos con 70 predictores.

La utilización de un Pipeline y validación cruzada estratificada permitió evaluar configuraciones de manera consistente y reducir el riesgo de fugas asociadas al ajuste del preprocesamiento. La comparación contra un clasificador trivial evidenció la importancia de utilizar métricas sensibles al desbalance de clases, especialmente F1, precision y recall.

La optimización mejoró los tres algoritmos. Random Forest presentó el mayor incremento respecto a su configuración inicial, mientras que HistGradientBoosting obtuvo el mayor F1 optimizado, la menor desviación estándar y la menor brecha entre entrenamiento y validación. Por estas razones se seleccionó como modelo definitivo.

La interpretación mediante Permutation Importance reveló una dependencia destacada de variables relacionadas con segmentos, cabeceras y ventanas TCP. Este análisis permite orientar futuras investigaciones sobre sesgos del entorno y requisitos de compatibilidad del extractor.

En el test final, el modelo detectó 1.829 de 1.830 flujos maliciosos, produjo dos falsas alarmas y alcanzó F1 de 0,999181. Los resultados demuestran un rendimiento experimental elevado en la captura analizada, sin justificar afirmaciones de detección universal de intrusiones o preparación para producción.

Finalmente, el Pipeline quedó persistido y se convirtió en un servicio de inferencia local con FastAPI y Docker. Las pruebas funcionales y las pruebas de paridad sobre 82 casos respaldan la integración, con diferencia máxima de scores de 0,0 en los entornos Windows y Linux evaluados. El ciclo experimental y el despliegue local se consideran completados para el alcance educativo. Quedan pendientes el dashboard y la validación externa independiente antes de considerar cualquier uso operacional. Las pruebas exploratorias posteriores mostraron 10/10 aciertos en la muestra de FTP/SSH y 4/8 en la muestra mixta de DoS/DDoS, con cuatro falsos negativos. Estos resultados respaldan una descripción del proyecto como detector experimental especializado en los patrones estudiados, no como IDS universal.

## 17. Referencias

1. Canadian Institute for Cybersecurity, University of New Brunswick. [Intrusion Detection Evaluation Dataset (CIC-IDS2017)](https://www.unb.ca/cic/datasets/ids-2017.html). Fuente primaria del dataset y descripción de escenarios.
2. CICFlowMeter. [Repositorio y descripción de las características de flujo](https://github.com/ahlashkari/CICFlowMeter); [documentación de características](https://github.com/ahlashkari/CICFlowMeter/blob/master/ReadMe.txt). Referencias técnicas del extractor; las versiones pueden diferir del extractor histórico del dataset.
3. Scikit-learn. [Permutation feature importance](https://scikit-learn.org/stable/modules/permutation_importance). Interpretación y limitaciones de la importancia por permutación.
4. Scikit-learn. [Model persistence](https://scikit-learn.org/stable/model_persistence.html). Compatibilidad de versiones y seguridad de la deserialización.
5. Scikit-learn. [Cross-validation: evaluating estimator performance](https://scikit-learn.org/stable/modules/cross_validation). Fundamentos de validación cruzada.
6. [Registros del proyecto, código y salidas de terminal — fuente propia]. Experimentos realizados durante diciembre de 2026. Base de las cifras empíricas de este informe; no constituye una publicación externa. Se conservó el informe experimental previo y se contrastó con el código de evaluación final, los CSV recuperados (optimización del modelo elegido e importancias), conteos de candidatos y salidas de terminal de FastAPI y Docker. Los registros históricos no sustituyen los artefactos originales de entrenamiento.

7. [Vista pública de CIC-IDS2017 en Hugging Face](https://huggingface.co/datasets/DarkingRayleigh/CIC-IDS2017/viewer). Procedencia declarada de la muestra benigna; no se verificó su día de captura.
8. [CSV público de muestra de un repositorio de terceros](https://github.com/DHARNIDHARAN-SK/transformer-cicids2017-intrusion-detection/blob/main/data/sample.csv). Procedencia declarada de las dos muestras mixtas; versión procesada, no fuente primaria. Las etiquetas, composiciones y respuestas HTTP de la sección 15.8 se contrastaron con los CSV y registros de esta conversación.

---

**Fin del informe técnico — ML-Network-Intrusion-Detection**
