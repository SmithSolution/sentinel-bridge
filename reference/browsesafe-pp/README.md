# BrowseSafe++ reference package

This directory contains the BrowseSafe++ reference implementation used by Sentinel Bridge for prompt-injection evaluation and adaptive security testing.

The upstream project and documentation are maintained at [perplexityai/browsesafe-plus-plus](https://github.com/perplexityai/browsesafe-plus-plus). Review the accompanying `LICENSE` and upstream attribution before redistribution.

## Development

Use Python 3.10 or newer:

```sh
python -m pip install -e '.[dev]'
python -m pytest
python -m build
```

Run security evaluations only against systems and content you are authorized to test. Do not commit generated browsing captures, credentials, datasets containing personal data, or customer information.
