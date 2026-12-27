<script lang="ts">
import { fullCube, VIEW_BOX } from "./cube.ts";
</script>

<svg class="cube working" viewBox={VIEW_BOX} aria-hidden="true">
  {#each fullCube as { name, paths }, order (order)}
    <g class="cube-{name}">
      {#each paths as path (path.d)}
        <path class={path.name && `cube-${path.name}`} fill={path.fill} d={path.d} />
      {/each}
    </g>
  {/each}
</svg>
