#include <iostream>
#include <fstream>
#include <vector>
#include <string>
#include <iomanip>
#include <filesystem>
#include <algorithm>
#include <openssl/evp.h>

namespace fs = std::filesystem;

// --- Helper Functions ---

std::string Trim(const std::string &str)
{
    size_t first = str.find_first_not_of(" \t\r\n");
    if (std::string::npos == first)
        return str;
    size_t last = str.find_last_not_of(" \t\r\n");
    return str.substr(first, (last - first + 1));
}

std::vector<unsigned char> HexToBytes(const std::string &hex)
{
    std::vector<unsigned char> bytes;
    for (size_t i = 0; i < hex.length(); i += 2)
    {
        std::string byteString = hex.substr(i, 2);
        unsigned char byte = (unsigned char)strtol(byteString.c_str(), NULL, 16);
        bytes.push_back(byte);
    }
    return bytes;
}

std::string BytesToHex(const std::vector<unsigned char> &data)
{
    std::stringstream ss;
    ss << std::hex << std::setfill('0');
    for (unsigned char c : data)
    {
        ss << std::setw(2) << (int)c;
    }
    return ss.str();
}

// --- HASH LOGIC 1: Dùng cho dữ liệu nhỏ (Vector) - Phục vụ KAT ---
std::vector<unsigned char> ComputeHashVector(const std::vector<unsigned char> &inputData, const std::string &algoName, int outLen)
{
    EVP_MD_CTX *mdctx = EVP_MD_CTX_new();
    const EVP_MD *md = EVP_get_digestbyname(algoName.c_str());
    std::vector<unsigned char> digest;

    if (!md)
    {
        EVP_MD_CTX_free(mdctx);
        return digest;
    }
    if (EVP_DigestInit_ex(mdctx, md, NULL) != 1)
    {
        EVP_MD_CTX_free(mdctx);
        return digest;
    }

    EVP_DigestUpdate(mdctx, inputData.data(), inputData.size());

    bool isXOF = (algoName.find("shake") != std::string::npos);
    if (isXOF)
    {
        if (outLen <= 0)
            outLen = 32;
        digest.resize(outLen);
        EVP_DigestFinalXOF(mdctx, digest.data(), outLen);
    }
    else
    {
        unsigned int len = 0;
        digest.resize(EVP_MD_size(md));
        EVP_DigestFinal_ex(mdctx, digest.data(), &len);
        digest.resize(len);
    }
    EVP_MD_CTX_free(mdctx);
    return digest;
}

// --- HASH LOGIC 2: Dùng cho File Lớn (Streaming) - Phục vụ Main ---
// Hàm này nhận vào std::istream thay vì vector để không tốn RAM
std::vector<unsigned char> ComputeHashStream(std::istream &input, const std::string &algoName, int outLen)
{
    EVP_MD_CTX *mdctx = EVP_MD_CTX_new();
    const EVP_MD *md = EVP_get_digestbyname(algoName.c_str());
    std::vector<unsigned char> digest;

    if (!md)
    {
        std::cerr << "Error: Unknown algorithm '" << algoName << "'" << std::endl;
        EVP_MD_CTX_free(mdctx);
        return digest;
    }

    if (EVP_DigestInit_ex(mdctx, md, NULL) != 1)
    {
        std::cerr << "Error: Digest Init failed" << std::endl;
        EVP_MD_CTX_free(mdctx);
        return digest;
    }

    // --- QUAN TRỌNG: Đọc từng chunk 64KB ---
    char buffer[65536];
    while (input.read(buffer, sizeof(buffer)))
    {
        EVP_DigestUpdate(mdctx, buffer, input.gcount());
    }
    // Update phần còn dư cuối cùng
    EVP_DigestUpdate(mdctx, buffer, input.gcount());

    bool isXOF = (algoName.find("shake") != std::string::npos);
    if (isXOF)
    {
        if (outLen <= 0)
            outLen = 32;
        digest.resize(outLen);
        EVP_DigestFinalXOF(mdctx, digest.data(), outLen);
    }
    else
    {
        unsigned int len = 0;
        digest.resize(EVP_MD_size(md));
        EVP_DigestFinal_ex(mdctx, digest.data(), &len);
        digest.resize(len);
    }

    EVP_MD_CTX_free(mdctx);
    return digest;
}

// --- NIST RSP Parsing Logic (Giữ nguyên dùng ComputeHashVector) ---
std::string DetectAlgoFromFilename(std::string filename)
{
    std::transform(filename.begin(), filename.end(), filename.begin(), ::tolower);
    if (filename.find("sha256") != std::string::npos)
        return "sha256";
    if (filename.find("sha512") != std::string::npos)
        return "sha512";
    if (filename.find("sha384") != std::string::npos)
        return "sha384";
    if (filename.find("sha224") != std::string::npos)
        return "sha224";
    if (filename.find("sha3_256") != std::string::npos)
        return "sha3-256";
    if (filename.find("sha3_512") != std::string::npos)
        return "sha3-512";
    if (filename.find("sha3_384") != std::string::npos)
        return "sha3-384";
    if (filename.find("sha3_224") != std::string::npos)
        return "sha3-224";
    if (filename.find("shake256") != std::string::npos)
        return "shake256";
    if (filename.find("shake128") != std::string::npos)
        return "shake128";
    return "";
}

void RunKAT(const std::string &folderPath)
{
    std::cout << "--- Running NIST KAT (Searching .rsp files) ---" << std::endl;
    if (!fs::exists(folderPath))
    {
        std::cerr << "Error: Directory '" << folderPath << "' not found." << std::endl;
        return;
    }
    int totalTests = 0, passedTests = 0;
    for (const auto &entry : fs::directory_iterator(folderPath))
    {
        if (entry.path().extension() == ".rsp")
        {
            std::string filename = entry.path().filename().string();
            std::string algo = DetectAlgoFromFilename(filename);
            if (algo.empty())
                continue;

            std::cout << "Testing " << filename << " as " << algo << "..." << std::endl;
            std::ifstream file(entry.path());
            std::string line;
            int len = -1, outLen = 0;
            std::string msgHex = "", expectedHex = "";

            while (std::getline(file, line))
            {
                line = Trim(line);
                if (line.empty() || line[0] == '#')
                    continue;
                if (line.find("Len =") == 0)
                    len = std::stoi(line.substr(5));
                else if (line.find("Msg =") == 0)
                    msgHex = Trim(line.substr(5));
                else if (line.find("OutputLen =") == 0)
                    outLen = std::stoi(line.substr(11)) / 8;
                else if (line.find("MD =") == 0 || line.find("Output =") == 0)
                {
                    size_t eqPos = line.find("=");
                    expectedHex = Trim(line.substr(eqPos + 1));

                    if (len >= 0 && len % 8 == 0)
                    {
                        std::vector<unsigned char> input;
                        if (len > 0)
                            input = HexToBytes(msgHex);

                        int currentOutLen = (algo.find("shake") != std::string::npos) ? (expectedHex.length() / 2) : 0;

                        // Dùng hàm Vector cho KAT (vì dữ liệu nhỏ)
                        std::vector<unsigned char> result = ComputeHashVector(input, algo, currentOutLen);
                        std::string resultHex = BytesToHex(result);

                        totalTests++;
                        if (resultHex == expectedHex)
                            passedTests++;
                        else
                            std::cout << "  [FAIL] " << filename << " Len=" << len << std::endl;
                    }
                    len = -1;
                    msgHex = "";
                    expectedHex = "";
                }
            }
        }
    }
    std::cout << "Result: " << passedTests << "/" << totalTests << " passed." << std::endl;
}

void PrintUsage(const char *progName)
{
    std::cout << "Usage: " << progName << " [options]\n"
              << "Options:\n"
              << "  --text <string>      Input text directly\n"
              << "  --in <file>          Input file path\n"
              << "  --out <file>         Output file path\n"
              << "  --algo <name>        Algorithm (sha256, sha3-512...)\n"
              << "  --kat <folder>       Run NIST KATs from .rsp files in folder\n";
}

int main(int argc, char *argv[])
{
    std::string textInput, inFile, outFile, algo = "sha256";
    std::string katFolder = "";
    int outLen = 32;

    OpenSSL_add_all_digests();

    for (int i = 1; i < argc; ++i)
    {
        std::string arg = argv[i];
        if (arg == "--text" && i + 1 < argc)
            textInput = argv[++i];
        else if (arg == "--in" && i + 1 < argc)
            inFile = argv[++i];
        else if (arg == "--out" && i + 1 < argc)
            outFile = argv[++i];
        else if (arg == "--algo" && i + 1 < argc)
            algo = argv[++i];
        else if (arg == "--outlen" && i + 1 < argc)
            outLen = std::stoi(argv[++i]);
        else if (arg == "--kat" && i + 1 < argc)
            katFolder = argv[++i];
    }

    if (!katFolder.empty())
    {
        RunKAT(katFolder);
        return 0;
    }

    if (textInput.empty() && inFile.empty())
    {
        PrintUsage(argv[0]);
        return 1;
    }

    std::vector<unsigned char> result;

    // --- XỬ LÝ CHÍNH SỬA ĐỔI TẠI ĐÂY ---
    if (!inFile.empty())
    {
        // Mở file và truyền thẳng stream vào hàm xử lý
        // KHÔNG được đọc toàn bộ file vào vector/ram
        std::ifstream file(inFile, std::ios::binary);
        if (!file.is_open())
        {
            std::cerr << "Error: Cannot open file " << inFile << std::endl;
            return 1;
        }
        // Dùng hàm Stream cho file lớn
        result = ComputeHashStream(file, algo, outLen);
    }
    else
    {
        // Xử lý text input (giả lập stream từ string)
        std::stringstream ss(textInput);
        result = ComputeHashStream(ss, algo, outLen);
    }

    // Output logic
    bool useHex = outFile.empty();
    if (useHex)
        std::cout << BytesToHex(result) << std::endl;
    else
    {
        std::ofstream out(outFile, std::ios::binary);
        out.write(reinterpret_cast<const char *>(result.data()), result.size());
    }

    return 0;
}