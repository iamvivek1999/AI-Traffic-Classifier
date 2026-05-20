import os
import joblib
import pandas as pd
import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier
from sklearn.svm import LinearSVC
from sklearn.neighbors import KNeighborsClassifier
from sklearn.tree import DecisionTreeClassifier
from sklearn.neural_network import MLPClassifier
from sklearn.model_selection import GridSearchCV
from sklearn.metrics import accuracy_score, classification_report
from src.preprocess import load_and_preprocess_data
from src.utils import setup_logger
from src.visualize import plot_confusion_matrix, plot_feature_importance, plot_roc_curve, plot_model_comparison

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
logger = setup_logger('train_model', os.path.join(BASE_DIR, 'logs/train_model.log'))

def train_and_evaluate(dataset_path):
    logger.info("Starting training pipeline...")
    
    try:
        X_train, X_test, y_train, y_test, class_names = load_and_preprocess_data(dataset_path, sample_size=50000)
    except FileNotFoundError:
        logger.error(f"Cannot train model without dataset at {dataset_path}")
        return

    models = {
        "Logistic Regression": LogisticRegression(max_iter=1000, n_jobs=-1, class_weight='balanced'),
        "Decision Tree": DecisionTreeClassifier(random_state=42, class_weight='balanced'),
        "Random Forest": RandomForestClassifier(n_estimators=50, random_state=42, n_jobs=-1, class_weight='balanced'),
        "K-Nearest Neighbors": KNeighborsClassifier(n_jobs=-1),
        "Support Vector Machine": LinearSVC(random_state=42, max_iter=2000, class_weight='balanced'),
        "Neural Network": MLPClassifier(hidden_layer_sizes=(32, 16), max_iter=200, random_state=42)
    }

    model_names_list = []
    accuracies_list = []
    best_model_name = ""
    best_acc = 0

    logger.info("Comparing multiple machine learning models...")

    for name, model in models.items():
        logger.info(f"-> Baseline Training {name}...")
        try:
            model.fit(X_train, y_train)
            acc = accuracy_score(y_test, model.predict(X_test))
            logger.info(f"{name} completed with Baseline Accuracy: {acc:.4f}")
            
            model_names_list.append(name)
            accuracies_list.append(acc)
            
            if acc > best_acc:
                best_acc = acc
                best_model_name = name
        except Exception as e:
            logger.error(f"Error training {name}: {e}")

    # 1. Model comparison chart
    plot_model_comparison(model_names_list, accuracies_list, save_path=os.path.join(BASE_DIR, 'results/graphs/model_comparison.png'))
    
    logger.info(f"\n--- Model Comparison Complete. Winner: {best_model_name} ({best_acc:.4f}) ---")
    
    # 2. Hyperparameter Tuning & Cross-Validation via GridSearchCV on the best architecture
    logger.info(f"Starting GridSearchCV tuning for the winning model: {best_model_name}")
    
    param_grid = {}
    base_estimator = models[best_model_name]
    
    if best_model_name == "Random Forest":
        param_grid = {'n_estimators': [50, 100], 'max_depth': [None, 20]}
    elif best_model_name == "Decision Tree":
        param_grid = {'max_depth': [None, 10, 50], 'min_samples_split': [2, 5]}
    elif best_model_name == "Logistic Regression":
        param_grid = {'C': [0.1, 1.0, 10.0]}
    elif best_model_name == "Support Vector Machine":
        param_grid = {'C': [0.1, 1.0, 10.0]}
    elif best_model_name == "K-Nearest Neighbors":
        param_grid = {'n_neighbors': [3, 5, 7]}
    elif best_model_name == "Neural Network":
        param_grid = {'hidden_layer_sizes': [(32,), (32, 16)], 'alpha': [0.0001, 0.001]}
        
    grid_search = GridSearchCV(base_estimator, param_grid, cv=3, n_jobs=-1, scoring='accuracy', verbose=1)
    grid_search.fit(X_train, y_train)
    
    tuned_model = grid_search.best_estimator_
    logger.info(f"Best hyperparameters found: {grid_search.best_params_}")
    
    y_pred = tuned_model.predict(X_test)
    tuned_acc = accuracy_score(y_test, y_pred)
    logger.info(f"Tuned Model Accuracy: {tuned_acc:.4f}")
    
    y_proba = None
    if hasattr(tuned_model, "predict_proba"):
        y_proba = tuned_model.predict_proba(X_test)
    elif hasattr(tuned_model, "decision_function"):
        decision = tuned_model.decision_function(X_test)
        if len(decision.shape) == 1:
            y_proba = np.vstack([-decision, decision]).T
            
    class_names_str = [str(c) for c in class_names]
    
    report = classification_report(y_test, y_pred, target_names=class_names_str)
    logger.info("\nClassification Report (Tuned Model):\n" + report)
    
    # Generate Visualizations tailored to the tuned model
    plot_confusion_matrix(y_test, y_pred, classes=class_names_str, 
                          save_path=os.path.join(BASE_DIR, 'results/graphs/confusion_matrix.png'))
                          
    if y_proba is not None:
        plot_roc_curve(y_test, y_proba, classes=class_names_str, 
                       save_path=os.path.join(BASE_DIR, 'results/graphs/roc_curve.png'))
    
    # Feature importance extraction
    df = pd.read_csv(dataset_path, nrows=1)
    target_cols = [col for col in df.columns if 'Label' in col or 'class' in col.lower()]
    target_col = target_cols[0] if target_cols else 'Label'
    feature_names = df.drop(columns=[target_col]).columns.tolist()
    
    if hasattr(tuned_model, "feature_importances_") and len(feature_names) == X_train.shape[1]:
        plot_feature_importance(tuned_model.feature_importances_, feature_names, 
                                save_path=os.path.join(BASE_DIR, 'results/graphs/feature_importance.png'))
    elif hasattr(tuned_model, "coef_") and len(feature_names) == X_train.shape[1]:
        importances = np.abs(tuned_model.coef_[0])
        plot_feature_importance(importances, feature_names, 
                                save_path=os.path.join(BASE_DIR, 'results/graphs/feature_importance.png'))
    
    os.makedirs(os.path.join(BASE_DIR, 'models'), exist_ok=True)
    model_path = os.path.join(BASE_DIR, 'models/traffic_model.pkl')
    # Save the cross-validated optimally tuned model strictly 
    joblib.dump(tuned_model, model_path)
    logger.info(f"Successfully saved heavily tuned {best_model_name} to {model_path}")

if __name__ == "__main__":
    dataset_file = os.path.join(BASE_DIR, 'dataset/NF-CSE-CIC-IDS2018-V2.csv')
    train_and_evaluate(dataset_file)
