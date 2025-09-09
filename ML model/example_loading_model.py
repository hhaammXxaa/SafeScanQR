# Load the saved model
loaded_model = joblib.load("best_model.pkl")
print("✅ Best model loaded successfully")

# Test on some sample URLs
sample_urls = [
    "http://malicious-example.com/login",
    "https://secure.google.com",
    "http://phishingsite.biz/paypal"
]

# Extract features for testing (must follow same preprocessing pipeline)
sample_data = pd.DataFrame(sample_urls, columns=["url"])

# Apply same feature engineering steps
sample_data['url_len'] = sample_data['url'].apply(lambda x: len(str(x)))
for a in feature:
    sample_data[a] = sample_data['url'].apply(lambda i: i.count(a))
sample_data['abnormal_url'] = sample_data['url'].apply(lambda i: abnormal_url(i))
sample_data['https'] = sample_data['url'].apply(lambda i: httpSecure(i))
sample_data['digits'] = sample_data['url'].apply(lambda i: digit_count(i))
sample_data['letters'] = sample_data['url'].apply(lambda i: letter_count(i))
sample_data['Shortining_Service'] = sample_data['url'].apply(lambda i: Shortining_Service(i))
sample_data['having_ip_address'] = sample_data['url'].apply(lambda i: having_ip_address(i))

# Final input features (drop same cols as training)
X_sample = sample_data.drop(['url'], axis=1)

# Predict
predictions = loaded_model.predict(X_sample)
print("Predictions:", predictions)


# Map predictions back to labels
label_map = {0: "benign", 1: "defacement", 2: "phishing", 3: "malware"}
predicted_labels = [label_map[p] for p in predictions]

for url, label in zip(sample_urls, predicted_labels):
    print(f"URL: {url} --> Prediction: {label}")
