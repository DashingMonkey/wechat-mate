interface BrandLogoProps {
  size?: number;
  className?: string;
}

/** WeChatMate 品牌 Logo（微信绿扁平双气泡 + 微信双聊图标） */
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
      <rect x="204" y="232" width="444" height="332" rx="92" fill="#7CE8AE" />
      <path
        d="M352 464C352 413.2 393.2 372 444 372H724C774.8 372 816 413.2 816 464V624C816 674.8 774.8 716 724 716H740V780C740 795.5 722.6 804.7 709.8 795.9L592 716H444C393.2 716 352 674.8 352 624V464Z"
        fill="#ffffff"
      />
      <g transform="translate(433.0 410.3) scale(3.04)">
        <path d="M 7.28 51.16 A 35.50 29.20 0 1 1 21.56 60.68 L 11.21 65.30 Q 9.20 66.20 8.92 64.02 Z" fill="#07C160" />
        <circle cx="24" cy="25" r="5" fill="#ffffff" />
        <circle cx="48" cy="25" r="5" fill="#ffffff" />
        <path
          d="M 82.30 79.24 A 29.00 23.80 0 1 1 93.96 71.49 L 92.63 82.01 Q 92.40 83.80 90.76 83.06 Z"
          fill="#ffffff"
          stroke="#ffffff"
          strokeWidth="10.2"
          strokeLinejoin="round"
        />
        <path
          d="M 82.30 79.24 A 29.00 23.80 0 1 1 93.96 71.49 L 92.63 82.01 Q 92.40 83.80 90.76 83.06 Z"
          fill="#07C160"
        />
        <circle cx="60.5" cy="50.5" r="4.2" fill="#ffffff" />
        <circle cx="80.5" cy="50.5" r="4.2" fill="#ffffff" />
      </g>
    </svg>
  );
}
