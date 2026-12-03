import pandas as pd
import joblib

from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report

# ==========================================
# 1. LOAD DATASET
# ==========================================

df = pd.read_csv("jobshield_cleaned.csv")

print("=" * 50)
print("         JOBSHIELD AI")
print("   Job Risk Analysis Assistant")
print("=" * 50)

print("\nDataset Loaded Successfully!")
print("Total Job Postings:", len(df))

# ==========================================
# 2. DATASET ANALYSIS
# ==========================================

print("\nJob Posting Distribution:")
print(df["fraudulent"].value_counts())

print("\nLegitimate-labelled Jobs:", (df["fraudulent"] == 0).sum())
print("Fraudulent-labelled Jobs:", (df["fraudulent"] == 1).sum())

# ==========================================
# 3. PREPARE TEXT DATA
# ==========================================

df["text"] = (
    df["title"].fillna("") + " " +
    df["company_profile"].fillna("") + " " +
    df["description"].fillna("") + " " +
    df["requirements"].fillna("")
)

X = df["text"]
y = df["fraudulent"]

# ==========================================
# 4. TEXT CONVERSION
# ==========================================

vectorizer = TfidfVectorizer(
    stop_words="english",
    max_features=5000
)

X_vectorized = vectorizer.fit_transform(X)

# ==========================================
# 5. TRAIN AND TEST SPLIT
# ==========================================

X_train, X_test, y_train, y_test = train_test_split(
    X_vectorized,
    y,
    test_size=0.2,
    random_state=42,
    stratify=y
)

# ==========================================
# 6. TRAIN MODEL
# ==========================================

model = LogisticRegression(
    class_weight="balanced",
    max_iter=1000
)

model.fit(X_train, y_train)

# ==========================================
# 7. MODEL EVALUATION
# ==========================================

y_pred = model.predict(X_test)

print("\n" + "=" * 50)
print("       MODEL EVALUATION")
print("=" * 50)

print(classification_report(y_test, y_pred))

# ==========================================
# 8. SAVE MODEL
# ==========================================

joblib.dump(model, "jobshield_model.pkl")
joblib.dump(vectorizer, "jobshield_vectorizer.pkl")

print("Model Saved Successfully!")

# ==========================================
# 9. JOB ANALYSIS
# ==========================================

print("\n" + "=" * 50)
print("       JOBSHIELD AI ANALYSIS")
print("=" * 50)

job_text = input("\nPaste Job Advertisement Text:\n")

text_vector = vectorizer.transform([job_text])

prediction = model.predict(text_vector)[0]

probabilities = model.predict_proba(text_vector)[0]

job_lower = job_text.lower()

# ==========================================
# 10. WARNING DETECTION
# ==========================================

warnings = []

if any(word in job_lower for word in [
    "registration fee",
    "processing fee",
    "pay to secure",
    "payment required",
    "pay upfront"
]):
    warnings.append("Possible upfront payment request detected.")

if any(word in job_lower for word in [
    "$5000",
    "high salary",
    "unlimited income",
    "earn thousands"
]):
    warnings.append("Check whether the salary claim is realistic.")

if any(word in job_lower for word in [
    "whatsapp",
    "telegram"
]):
    warnings.append("Verify the recruiter through official company channels.")

if any(word in job_lower for word in [
    "no experience",
    "no skills required"
]):
    warnings.append("Check whether job requirements are clearly explained.")

# ==========================================
# 11. DISPLAY ANALYSIS
# ==========================================

print("\n" + "=" * 50)
print("          ANALYSIS RESULT")
print("=" * 50)

if prediction == 1:
    print("\nWARNING: Suspicious indicators detected!")
    print("Please verify this job independently.")
else:
    print("\nNo strong suspicious pattern detected.")
    print("Please verify the employer independently.")

# ==========================================
# 12. EXPLAINABLE INDICATORS
# ==========================================

print("\nDetected Indicators:")

if warnings:
    for warning in warnings:
        print("-", warning)
else:
    print("No indicators matched our basic warning rules.")

# ==========================================
# 13. MODEL SCORE
# ==========================================

print("\nModel Fraud-label Score:",
      round(probabilities[1] * 100, 2), "%")

# ==========================================
# 14. SMART VERIFICATION CHECKLIST
# ==========================================

print("\n" + "=" * 50)
print("      SMART VERIFICATION CHECKLIST")
print("=" * 50)

checklist = [
    "Check the official company website.",
    "Verify the job on the official careers page.",
    "Check recruiter contact details independently.",
    "Do not pay money to secure a job.",
    "Avoid sharing sensitive personal information before verification."
]

for item in checklist:
    print("[ ]", item)

if "whatsapp" in job_lower or "telegram" in job_lower:
    print("\n[ ] Verify whether the recruiter contact is officially listed.")

if any(word in job_lower for word in [
    "registration fee",
    "processing fee",
    "pay to secure",
    "payment required",
    "pay upfront"
]):
    print("[ ] Investigate the payment request carefully.")

if any(word in job_lower for word in [
    "$5000",
    "high salary",
    "unlimited income",
    "earn thousands"
]):
    print("[ ] Compare the salary with similar job postings.")

# ==========================================
# 15. SAFETY MESSAGE
# ==========================================

print("\n" + "=" * 50)
print("           SAFETY NOTICE")
print("=" * 50)

print("The model score is not proof of fraud.")
print("Verify the job using independent official sources.")

print("\n" + "=" * 50)
print("       JOBSHIELD AI COMPLETED")
print("=" * 50)
# ==========================================
# 16. JOBSHIELD AI CHAT ASSISTANT
# ==========================================

print("\n" + "=" * 50)
print("       JOBSHIELD AI CHAT ASSISTANT")
print("=" * 50)

print("Ask questions about job safety.")
print("Type 'exit' to stop.")

while True:

    question = input("\nYou: ").lower().strip()

    if question == "exit":
        print("JobShield AI: Thank you for using JobShield AI!")
        break

    elif "suspicious" in question or "why" in question:

        print("JobShield AI: This job contains warning indicators.")
        print("Check payment requests, salary claims,")
        print("and recruiter contact details independently.")

    elif "verify" in question or "company" in question:

        print("JobShield AI: Visit the official company website.")
        print("Check its careers page and recruiter details.")

    elif "payment" in question or "money" in question or "fee" in question:

        print("JobShield AI: Be cautious about requests to pay")
        print("money to secure a job. Verify independently.")

    elif "whatsapp" in question or "contact" in question:

        print("JobShield AI: Verify the contact through")
        print("the company's official communication channels.")

    else:

        print("JobShield AI: I can help you understand job risks.")
        print("Ask about suspicious indicators, verification,")
        print("payment requests or recruiter contacts.")