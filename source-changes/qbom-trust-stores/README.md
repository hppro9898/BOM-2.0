# QBOM rules pack: CA bundles inside Python packages

Add this to `noise.trustStores` in the built-in QBOM rules pack, after `[\\/]ca-trust[\\/]`:

```json
"[\\\\/](site|dist)-packages[\\\\/](.*[\\\\/])?cacerts?\\.(pem|crt|txt)$"
```

Packages such as `botocore` (`cacert.pem`) and `httplib2` (`cacerts.txt`) ship their own copy of the public root certificates, as `certifi` does. Only `certifi` was recognised, so the others were counted as the bank's own certificates.

The pattern needs both a Python package folder and the bundle's file name. A certificate at `conf/ssl/cacert.pem` still counts.
