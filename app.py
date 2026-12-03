from flask import Flask, render_template, request
import joblib

app = Flask(__name__)

# Load saved ML model and vectorizer
model = joblib.load("jobshield_model.pkl")
vectorizer = joblib.load("jobshield_vectorizer.pkl")


@app.route("/", methods=["GET", "POST"])
def home():

    result = None
    warnings = []
    checklist = []
    score = None
    job_text = ""

    if request.method == "POST":

        job_text = request.form.get("job_text", "")
        job_lower = job_text.lower()

        text_vector = vectorizer.transform([job_text])

        prediction = model.predict(text_vector)[0]
        probabilities = model.predict_proba(text_vector)[0]

        score = round(probabilities[1] * 100, 2)

        # Warning detection
        if any(word in job_lower for word in [
            "registration fee", "processing fee",
            "pay to secure", "payment required",
            "pay upfront"
        ]):
            warnings.append("Possible upfront payment request detected.")

        if any(word in job_lower for word in [
            "$5000", "high salary",
            "unlimited income", "earn thousands"
        ]):
            warnings.append("Check whether the salary claim is realistic.")

        if any(word in job_lower for word in [
            "whatsapp", "telegram"
        ]):
            warnings.append("Verify the recruiter through official company channels.")

        if any(word in job_lower for word in [
            "no experience", "no skills required"
        ]):
            warnings.append("Check whether job requirements are clearly explained.")

        # Prediction result
        if prediction == 1:
            result = "Suspicious Indicators Detected"
        else:
            result = "No Strong Suspicious Pattern Detected"

        # Verification checklist
        checklist = [
            "Check the official company website.",
            "Verify the job on the official careers page.",
            "Check recruiter contact details independently.",
            "Do not pay money to secure a job.",
            "Avoid sharing sensitive personal information before verification."
        ]

        if "whatsapp" in job_lower or "telegram" in job_lower:
            checklist.append("Verify whether the recruiter contact is officially listed.")

        if any(word in job_lower for word in [
            "registration fee", "processing fee",
            "pay to secure", "payment required", "pay upfront"
        ]):
            checklist.append("Investigate the payment request carefully.")

        if any(word in job_lower for word in [
            "$5000", "high salary", "unlimited income", "earn thousands"
        ]):
            checklist.append("Compare the salary with similar job postings.")

    return render_template(
        "index.html",
        result=result,
        warnings=warnings,
        checklist=checklist,
        score=score,
        job_text=job_text
    )


if __name__ == "__main__":
    app.run(debug=True)