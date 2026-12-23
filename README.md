\# Phishing Website Detection



Machine learning app that classifies a website as phishing or legitimate.



\## Dataset

UCI Phishing Websites (11,055 records, 30 features), CSV copy from Kaggle.

5,849 records remain after removing duplicates.



\## Results

\- Logistic Regression: 91.28%

\- Decision Tree: 91.71%

\- Random Forest: 94.19%

\- Tuned Random Forest: 94.79%



\## How to Run

pip install -r requirements.txt

streamlit run app/app.py

