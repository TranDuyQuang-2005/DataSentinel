# Kịch bản thuyết trình 3–5 phút

“Trong doanh nghiệp, một con số sai không chỉ cần được phát hiện; người phụ trách còn cần biết sai ở đâu, nguyên nhân nào có bằng chứng và sau xử lý thì dữ liệu đã thực sự trở lại đúng hay chưa.

Đây là DataSentinel. Tôi đang dùng dữ liệu minh họa. Trên giao diện, người dùng kết nối nguồn chỉ đọc, chọn bảng và khóa nghiệp vụ, rồi định nghĩa chỉ số cùng nguồn đối chiếu. Với ví dụ bán hàng, người dùng không cần nhập đáp án nguyên nhân hay chọn thuật toán.

Khi chạy kiểm tra, DataSentinel cho thấy giá trị đối chiếu và giá trị quan sát đang chênh lệch. Tôi tiếp tục điều tra. Đồ thị truy vết tô đúng các phép kết hợp dữ liệu có bằng chứng liên quan, không tô mọi thành phần. Bảng bên dưới cho thấy số ban đầu, số quan sát và số sau can thiệp thử. Can thiệp này chỉ kiểm chứng giả thuyết, không sửa cơ sở dữ liệu.

Ở chế độ giám sát tự động, worker vẫn chạy khi browser đóng. Khi fixture bên ngoài tạo sai lệch, ứng dụng sinh thông báo và mở sự cố. Sau khi người phụ trách sửa dữ liệu bằng quy trình riêng, nút Kiểm tra lại thực hiện truy vấn mới; chỉ khi reference còn hợp lệ và sai lệch thực sự hết thì sự cố mới được đóng.

DataSentinel hiện là ứng viên dự thi phạm vi một phần. P0/BCRV vẫn là authority kiểm chứng; model chỉ hỗ trợ xếp hạng. Một số cơ chế và dynamic-reference RCA chưa được hỗ trợ, Impact Analysis mới được đo trong phạm vi hẹp, và đánh giá độc lập vẫn đang bị chặn bởi điều kiện bên ngoài. Sản phẩm không tuyên bố vượt trội hay sẵn sàng production.”
