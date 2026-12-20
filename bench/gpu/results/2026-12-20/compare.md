> B = podman flags equivalent to the config the ctnode ext gpu generates; the end-to-end measurement through the ctnode daemon is not done yet (blocked by gateway-guard on a rootless host). Keeper opt skipped: gnome-shell holds the GPU on this host. Current = A (podman+CDI, 10 runs); B 10 runs; ablations 5 runs.

# So sánh GPU: hạ tầng hiện tại và ctnode

GPU: NVIDIA GeForce GTX 1050, driver 580.196.07. Cột trống (—) là chưa có số liệu. "Thay đổi" = ctnode + tối ưu so với hiện tại; coi là không đổi nếu chênh dưới max(3%, độ nhiễu p95).

| metric | Hiện tại (podman+CDI) | ctnode tắt tối ưu | ctnode + tối ưu | thay đổi | Nghĩa là gì |
|---|---|---|---|---|---|
| init_to_first_kernel_ms | 105 ms | — | 95.06 ms | -9.4% (không đổi) | Từ lúc chương trình bắt đầu đến khi GPU chạy xong việc đầu tiên. Càng nhỏ càng tốt. |
| jit_first_launch_ms | 8.3 giây | — | 8.3 giây | -0.2% (không đổi) | Lần đầu chạy một chương trình GPU mới phải biên dịch, mất bao lâu. Càng nhỏ càng tốt. |
| launch_latency_stream_us | 7.05 us | — | 7.26 us | +3.0% (không đổi) | Độ trễ gửi một lệnh nhỏ cho GPU theo cách thường. Càng nhỏ càng tốt. |
| launch_latency_graph_us | 1.45 us | — | 1.45 us | +0.0% (không đổi) | Độ trễ gửi lệnh khi đã ghi sẵn cả chuỗi việc (CUDA graph). Càng nhỏ càng tốt. |
| h2d_pageable_gbps | 4.86 GB/s | — | 4.96 GB/s | +2.1% (không đổi) | Tốc độ chép dữ liệu từ RAM sang GPU (RAM thường). Càng lớn càng tốt. |
| h2d_pinned_gbps | 6.62 GB/s | — | 6.63 GB/s | +0.1% (không đổi) | Tốc độ chép từ RAM sang GPU khi RAM được ghim sẵn. Càng lớn càng tốt. |
| d2h_pinned_gbps | 6.68 GB/s | — | 6.68 GB/s | +0.1% (không đổi) | Tốc độ chép kết quả từ GPU về RAM (RAM ghim sẵn). Càng lớn càng tốt. |
| sgemm_gflops | 2113 GFLOPS | — | 2111 GFLOPS | -0.1% (không đổi) | Sức tính thô của GPU khi nhân ma trận lớn. Càng lớn càng mạnh. |
| resnet50_fp32_ips | 118 img/s | — | 118 img/s | +0.2% (không đổi) | Số ảnh nhận diện được mỗi giây (mạng ResNet50, số chính xác cao). Càng lớn càng tốt. |
| resnet50_fp16_ips | 108 img/s | — | 108 img/s | +0.6% (không đổi) | Số ảnh nhận diện được mỗi giây (ResNet50, số nửa độ chính xác, nhanh hơn). Càng lớn càng tốt. |
| resnet50_fp32_p95_ms | 68.06 ms | — | 67.98 ms | -0.1% (không đổi) | Thời gian xử lý một lô ảnh ở lượt chậm nhất trong 20 lượt (số chính xác cao). Càng nhỏ càng đều tay. |
| resnet50_fp16_p95_ms | 74.34 ms | — | 73.98 ms | -0.5% (không đổi) | Thời gian xử lý một lô ảnh ở lượt chậm nhất trong 20 lượt (nửa độ chính xác). Càng nhỏ càng đều tay. |
| wall_cold_start_ms | 533 ms | — | 525 ms | -1.5% (không đổi) | Bật từ trạng thái nguội đến khi chạy được việc, tính theo đồng hồ treo tường. Càng nhỏ càng tốt. |
| jit_relaunch_ms | 8.3 giây | — | 17.85 ms | -99.8% (tốt hơn) | Mở lại chương trình GPU lần sau mất bao lâu để sẵn sàng; có cache thì gần như tức thì. |
| multi1_agg_gflops | 2100 GFLOPS | — | 2099 GFLOPS | -0.0% (không đổi) | Sức tính khi 1 chương trình dùng GPU một mình. |
| multi2_agg_gflops | 2055 GFLOPS | — | 2010 GFLOPS | -2.2% (không đổi) | Tổng sức tính khi 2 chương trình dùng chung GPU. Gần mức 1 chương trình là chia sẻ tốt. |
| multi4_agg_gflops | 2027 GFLOPS | — | 2003 GFLOPS | -1.2% (không đổi) | Tổng sức tính khi 4 chương trình dùng chung GPU. Gần mức 1 chương trình là chia sẻ tốt. |
| multi4_p95_iter_ms | 19.40 ms | — | 19.42 ms | +0.1% (không đổi) | Khi 4 chương trình dùng chung, một vòng việc ở lượt chậm nhất mất bao lâu. Càng nhỏ càng ít bị giật. |
| oom_failures | 2.00 count | — | 1.00 count | -50.0% (tốt hơn) | Số lần chương trình chết vì hết bộ nhớ GPU khi chạy chung. Mong muốn bằng 0. |
| admission_rejects | — | — | 1.00 count | — | Số việc bị từ chối từ đầu vì GPU không đủ chỗ, thay vì chạy rồi chết giữa chừng. Nhiều là hệ thống đang giữ an toàn. |

## Từng tối ưu có tác dụng không

| tối ưu tắt đi | metric nhắm tới | khi tắt | khi bật (ctnode) | bật tối ưu đổi |
|---|---|---|---|---|
| giữ cache biên dịch | jit_relaunch_ms | 8.5 giây | 17.85 ms | -99.8% (tốt hơn) |
| giữ cache biên dịch | jit_first_launch_ms | 8.4 giây | 8.3 giây | -0.5% (không đổi) |
| nạp GPU lười | init_to_first_kernel_ms | 92.53 ms | 95.06 ms | +2.7% (không đổi) |
| nạp GPU lười | wall_cold_start_ms | 564 ms | 525 ms | -6.9% (tốt hơn) |
| giữ GPU thức (persistence) | init_to_first_kernel_ms | — | 95.06 ms | — |
| giữ GPU thức (persistence) | wall_cold_start_ms | — | 525 ms | — |
| kiểm soát nhận việc | oom_failures | 2.00 count | 1.00 count | -50.0% (tốt hơn) |
| kiểm soát nhận việc | admission_rejects | 0.00 count | 1.00 count | tốt hơn (không so được %) |

## Kết luận

Có tác dụng rõ: giữ cache biên dịch, kiểm soát nhận việc, nạp GPU lười. Riêng giữ GPU thức (keeper/persistence) chỉ thể hiện rõ trên máy chạy không màn hình (headless); máy này có gnome-shell giữ GPU sẵn nên kết quả ở đây không phản ánh hết. Máy đo: persistence = Disabled.
