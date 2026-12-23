# Public training datasets

- Use the GeneratedLabelledFlows / TrafficLabelling CSVs for CIC-IDS2017. MachineLearningCSV omits source IP and timestamp. The adapter converts Atlantic local time to UTC and interprets hours 1–7 as PM. [Official CIC-IDS2017 page](https://www.unb.ca/cic/datasets/ids-2017.html)
- Use the four headerless raw UNSW-NB15_1.csv through UNSW-NB15_4.csv files. The training-set/testing-set exports omit source IP and time. [Official UNSW-NB15 page](https://research.unsw.edu.au/projects/unsw-nb15-dataset)

The person downloading the files must check the licence terms on the official pages.

```sh
python -m pipeline.adapters cicids flows1.csv flows2.csv --out data/public
python -m pipeline.adapters unsw UNSW-NB15_1.csv UNSW-NB15_2.csv UNSW-NB15_3.csv UNSW-NB15_4.csv --out data/public
```

The CLI builds features per input file, reports label, attack type and skipped-row counts, and writes cicids.parquet or unsw.parquet. Each supported flow becomes a connection event. Destination ports 21, 22 and 80/443/8080 map to FTP, SSH and HTTP respectively. Other ports are skipped. Username, status code and payload remain unset.

CIC-IDS2017 SSH-Patator, FTP-Patator, Web Attack SQL Injection and Web Attack XSS map to ssh_brute, ftp_brute, sqli and xss. Other attacks, including all UNSW-NB15 categories, keep label 1 with no attack type. Benign flows have label 0.

**Public rows are for training only and must never enter the test set.**
