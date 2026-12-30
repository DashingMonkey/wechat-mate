interface BrandLogoProps {
  size?: number;
  className?: string;
}

/** WeChatMate 品牌 Logo（微信绿扁平圆角方底 + 双对话气泡 + AI 星芒） */
export function BrandLogo({ size = 24, className }: BrandLogoProps) {
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="64 64 896 896"
      width={size}
      height={size}
      fill="none"
      className={className}
      aria-hidden="true"
    >
      <rect x="64" y="64" width="896" height="896" rx="208" fill="#07C160" />
      <rect x="196" y="224" width="448" height="332" rx="100" fill="#7CE8AE" />
      <circle cx="348" cy="376" r="30" fill="#07C160" />
      <circle cx="486" cy="376" r="30" fill="#07C160" />
      <path
        d="M356 468C356 417.2 397.2 376 448 376H728C778.8 376 820 417.2 820 468V628C820 678.8 778.8 720 728 720H744V784C744 799.5 726.6 808.7 713.8 799.9L596 720H448C397.2 720 356 678.8 356 628V468Z"
        fill="#ffffff"
      />
      <path
        d="M588 456C594 510 618 534 672 540C618 546 594 570 588 624C582 570 558 546 504 540C558 534 582 510 588 456Z"
        fill="#07C160"
      />
      <circle cx="496" cy="616" r="18" fill="#07C160" opacity="0.55" />
    </svg>
  );
}
