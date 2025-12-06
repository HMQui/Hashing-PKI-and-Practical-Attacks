#include <iostream>
#include <string>
#include <vector>
#include <cstdio>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/pem.h>
#include <openssl/err.h>
#include <openssl/bio.h>

// Print BIO buffer to stdout
void PrintBio(BIO *bio, const std::string &label)
{
    char buffer[4096];
    int len = BIO_read(bio, buffer, sizeof(buffer) - 1);
    if (len > 0)
    {
        buffer[len] = '\0';
        std::cout << label << (label.empty() ? "" : ":\n") << buffer << std::endl;
    }
}

// Convert ASN1_TIME to string representation
std::string TimeToString(const ASN1_TIME *time)
{
    BIO *bio = BIO_new(BIO_s_mem());
    ASN1_TIME_print(bio, time);
    char buffer[100];
    int len = BIO_read(bio, buffer, sizeof(buffer) - 1);
    buffer[len] = '\0';
    BIO_free(bio);
    return std::string(buffer);
}

// Load, parse, and analyze X.509 certificate
void ProcessCertificate(const std::string &certPath, const std::string &issuerPath)
{
    FILE *fp = fopen(certPath.c_str(), "rb");
    if (!fp)
    {
        std::cerr << "Error: Cannot open " << certPath << std::endl;
        return;
    }
    X509 *cert = PEM_read_X509(fp, nullptr, nullptr, nullptr);
    fclose(fp);

    if (!cert)
    {
        std::cerr << "Error: Could not parse X.509 certificate." << std::endl;
        return;
    }

    std::cout << "=== X.509 Certificate Analysis ===" << std::endl;

    // Subject and Issuer
    char *subject = X509_NAME_oneline(X509_get_subject_name(cert), nullptr, 0);
    char *issuer = X509_NAME_oneline(X509_get_issuer_name(cert), nullptr, 0);
    std::cout << "Subject: " << subject << std::endl;
    std::cout << "Issuer:  " << issuer << std::endl;
    OPENSSL_free(subject);
    OPENSSL_free(issuer);

    // Signature Algorithm
    const X509_ALGOR *sigAlg;
    const ASN1_BIT_STRING *sig;
    X509_get0_signature(&sig, &sigAlg, cert);
    std::cout << "Signature Algorithm: " << OBJ_nid2ln(OBJ_obj2nid(sigAlg->algorithm)) << std::endl;

    // Validity period
    std::cout << "Validity:" << std::endl;
    std::cout << "  Not Before: " << TimeToString(X509_get0_notBefore(cert)) << std::endl;
    std::cout << "  Not After:  " << TimeToString(X509_get0_notAfter(cert)) << std::endl;

    // Key Usage extension
    ASN1_BIT_STRING *usage = (ASN1_BIT_STRING *)X509_get_ext_d2i(cert, NID_key_usage, nullptr, nullptr);
    if (usage)
    {
        std::cout << "Key Usage (Hex): ";
        for (int i = 0; i < usage->length; ++i)
            printf("%02X", usage->data[i]);
        std::cout << std::endl;
    }

    // Subject Alternative Names (SANs)
    GENERAL_NAMES *sans = (GENERAL_NAMES *)X509_get_ext_d2i(cert, NID_subject_alt_name, nullptr, nullptr);
    if (sans)
    {
        std::cout << "SANs: ";
        for (int i = 0; i < sk_GENERAL_NAME_num(sans); ++i)
        {
            const GENERAL_NAME *name = sk_GENERAL_NAME_value(sans, i);
            if (name->type == GEN_DNS)
            {
                unsigned char *dns;
                ASN1_STRING_to_UTF8(&dns, name->d.dNSName);
                std::cout << dns << " ";
                OPENSSL_free(dns);
            }
        }
        std::cout << std::endl;
        sk_GENERAL_NAME_pop_free(sans, GENERAL_NAME_free);
    }

    // Verify signature using issuer key or self-signed check
    std::cout << "Signature Verification: ";
    if (!issuerPath.empty())
    {
        FILE *fpIssuer = fopen(issuerPath.c_str(), "rb");
        if (!fpIssuer)
        {
            std::cout << "[ERROR] Cannot open Issuer Cert." << std::endl;
        }
        else
        {
            X509 *issuerCert = PEM_read_X509(fpIssuer, nullptr, nullptr, nullptr);
            fclose(fpIssuer);
            if (issuerCert)
            {
                EVP_PKEY *issuerKey = X509_get_pubkey(issuerCert);
                if (issuerKey && X509_verify(cert, issuerKey) == 1)
                {
                    std::cout << "[PASS] Verified with Issuer Key." << std::endl;
                }
                else
                {
                    std::cout << "[FAIL] Signature Invalid!" << std::endl;
                }
                if (issuerKey)
                    EVP_PKEY_free(issuerKey);
                X509_free(issuerCert);
            }
        }
    }
    else
    {
        // Check if self-signed
        if (X509_check_issued(cert, cert) == X509_V_OK)
        {
            EVP_PKEY *selfKey = X509_get_pubkey(cert);
            if (selfKey && X509_verify(cert, selfKey) == 1)
                std::cout << "[PASS] Self-signed Verified." << std::endl;
            else
                std::cout << "[FAIL] Self-signed Invalid!" << std::endl;
            if (selfKey)
                EVP_PKEY_free(selfKey);
        }
        else
        {
            std::cout << "[WARNING] Missing Issuer. Cannot verify signature (Fail Closed)." << std::endl;
        }
    }

    // Output public key information and PEM format
    EVP_PKEY *pkey = X509_get_pubkey(cert);
    if (pkey)
    {
        int id = EVP_PKEY_id(pkey);
        std::cout << "Public Key Algorithm: " << OBJ_nid2ln(id) << " (" << EVP_PKEY_bits(pkey) << " bits)" << std::endl;
        std::cout << "--- Public Key (PEM) ---" << std::endl;
        BIO *bioKey = BIO_new(BIO_s_mem());
        PEM_write_bio_PUBKEY(bioKey, pkey);
        PrintBio(bioKey, "");
        BIO_free(bioKey);
        EVP_PKEY_free(pkey);
    }

    X509_free(cert);
}

int main(int argc, char *argv[])
{
    if (argc < 3 || std::string(argv[1]) != "--in")
    {
        std::cout << "Usage: " << argv[0] << " --in <cert.pem> [--issuer <issuer.pem>]" << std::endl;
        return 1;
    }

    std::string certPath = argv[2];
    std::string issuerPath = "";

    // Parse optional issuer certificate argument
    for (int i = 3; i < argc; ++i)
    {
        if (std::string(argv[i]) == "--issuer" && i + 1 < argc)
            issuerPath = argv[++i];
    }

    OpenSSL_add_all_algorithms();
    ProcessCertificate(certPath, issuerPath);
    return 0;
}