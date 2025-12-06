#include <iostream>
#include <fstream>
#include <vector>
#include <string>

// Fastcoll luôn tạo ra khối va chạm dài 128 bytes ở cuối file
#define COLLISION_SIZE 128

int main(int argc, char *argv[])
{
    // 1. Mở chính file này để đọc
    std::ifstream file(argv[0], std::ios::binary | std::ios::ate);
    if (!file)
    {
        return 0;
    }

    // 2. Lấy kích thước file
    std::streamsize size = file.tellg();
    if (size < COLLISION_SIZE)
    {
        std::cout << "I am just a template. Run fastcoll on me!\n";
        return 0;
    }

    // 3. Đọc 128 byte cuối cùng (Collision Block)
    file.seekg(-COLLISION_SIZE, std::ios::end);
    std::vector<char> block(COLLISION_SIZE);
    file.read(block.data(), COLLISION_SIZE);

    // 4. Kiểm tra sự khác biệt (THE TRICK)
    // Tính tổng các byte trong khối đuôi để phân biệt 2 file
    int sum = 0;
    for (char c : block)
        sum += (unsigned char)c;

    // 5. Hành vi rẽ nhánh dựa trên nội dung khối va chạm
    if (sum % 2 == 0)
    {
        std::cout << "[+] I am the GOOD program (File A).\n";
    }
    else
    {
        std::cout << "[-] I am the EVIL program (File B).\n";
    }

    return 0;
}