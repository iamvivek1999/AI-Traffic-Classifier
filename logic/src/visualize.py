import matplotlib.pyplot as plt
import seaborn as sns
import numpy as np
import os
from src.utils import setup_logger

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
logger = setup_logger('visualize', os.path.join(BASE_DIR, 'logs/visualize.log'))

def plot_confusion_matrix(y_true, y_pred, classes, title='Confusion Matrix', save_path=None):
    from sklearn.metrics import confusion_matrix
    cm = confusion_matrix(y_true, y_pred)
    
    plt.figure(figsize=(10, 8))
    sns.heatmap(cm, annot=True, fmt='d', cmap='Blues', xticklabels=classes, yticklabels=classes)
    plt.title(title)
    plt.ylabel('True Label')
    plt.xlabel('Predicted Label')
    plt.tight_layout()
    
    if save_path:
        os.makedirs(os.path.dirname(save_path), exist_ok=True)
        plt.savefig(save_path)
        logger.info(f"Saved confusion matrix to {save_path}")
    else:
        plt.show()
    plt.close()

def plot_feature_importance(importances, feature_names, top_n=20, title='Feature Importance', save_path=None):
    indices = np.argsort(importances)[::-1][:top_n]
    
    # Limit to available features if less than top_n
    top_n = min(top_n, len(feature_names))
    
    plt.figure(figsize=(12, 8))
    plt.title(title)
    plt.bar(range(top_n), importances[indices], align="center")
    plt.xticks(range(top_n), [feature_names[i] for i in indices], rotation=45, ha='right')
    plt.xlim([-1, top_n])
    plt.tight_layout()
    
    if save_path:
        os.makedirs(os.path.dirname(save_path), exist_ok=True)
        plt.savefig(save_path)
        logger.info(f"Saved feature importance to {save_path}")
    else:
        plt.show()
    plt.close()

def plot_correlation_matrix(df, save_path=None):
    plt.figure(figsize=(12, 10))
    # Sub-sample memory-intensive heatmaps
    if len(df) > 20000:
        corr = df.sample(min(20000, len(df))).corr()
    else:
        corr = df.corr()
    
    sns.heatmap(corr, cmap='coolwarm', xticklabels=False, yticklabels=False)
    plt.title('Dataset Feature Correlation Matrix')
    plt.tight_layout()
    
    if save_path:
        os.makedirs(os.path.dirname(save_path), exist_ok=True)
        plt.savefig(save_path)
        logger.info(f"Saved correlation matrix to {save_path}")
    else:
        plt.show()
    plt.close()

def plot_roc_curve(y_true, y_pred_proba, classes, title='ROC Curve', save_path=None):
    from sklearn.metrics import roc_curve, auc
    
    plt.figure(figsize=(10, 8))
    
    # Binary handler
    if len(classes) == 2:
        if y_pred_proba.shape[1] == 2:
            preds = y_pred_proba[:, 1]
        else:
            preds = y_pred_proba
            
        fpr, tpr, _ = roc_curve(y_true, preds)
        roc_auc = auc(fpr, tpr)
        plt.plot(fpr, tpr, color='darkorange', lw=2, label=f'ROC curve (area = {roc_auc:.2f})')
    else:
        # Multi-class via one-vs-rest binary conversion strategy
        from sklearn.preprocessing import label_binarize
        y_true_bin = label_binarize(y_true, classes=range(len(classes)))
        
        for i in range(len(classes)):
            if i < y_pred_proba.shape[1]:
                fpr, tpr, _ = roc_curve(y_true_bin[:, i], y_pred_proba[:, i])
                roc_auc = auc(fpr, tpr)
                plt.plot(fpr, tpr, lw=2, label=f'Class {classes[i]} (area = {roc_auc:.2f})')
                
    plt.plot([0, 1], [0, 1], color='navy', lw=2, linestyle='--')
    plt.xlim([0.0, 1.0])
    plt.ylim([0.0, 1.05])
    plt.xlabel('False Positive Rate')
    plt.ylabel('True Positive Rate')
    plt.title(title)
    plt.legend(loc="lower right")
    
    if save_path:
        os.makedirs(os.path.dirname(save_path), exist_ok=True)
        plt.savefig(save_path)
        logger.info(f"Saved ROC curve to {save_path}")
    else:
        plt.show()
    plt.close()

def plot_model_comparison(model_names, accuracies, title='Model Accuracy Comparison', save_path=None):
    plt.figure(figsize=(10, 6))
    sns.barplot(x=accuracies, y=model_names, palette='viridis')
    plt.xlim([0.0, 1.05])
    plt.xlabel('Accuracy')
    plt.ylabel('Model')
    plt.title(title)
    plt.tight_layout()
    
    if save_path:
        os.makedirs(os.path.dirname(save_path), exist_ok=True)
        plt.savefig(save_path)
        logger.info(f"Saved model comparison chart to {save_path}")
    else:
        plt.show()
    plt.close()
